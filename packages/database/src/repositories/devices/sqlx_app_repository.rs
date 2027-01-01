//! `AppRepository` on Postgres (`app_levels`, `app_pins`), implemented by the device repository,
//! which owns the audit log the level changes write to.

use std::collections::{BTreeMap, BTreeSet};

use async_trait::async_trait;
use headquarter_core::{AppRepository, Audit, DomainResult, Level, PinEnvelope, PinPreference};
use jiff::Timestamp;
use jiff_sqlx::ToSqlx;
use uuid::Uuid;

use crate::repositories::devices::pin_preferences::{advance_plaintext_pins, lock_plaintext_pins};
use crate::repositories::devices::sqlx_device_repository::{
    SqlxDeviceRepository, failed, invalid, record,
};

#[async_trait]
impl AppRepository for SqlxDeviceRepository {
    async fn levels(&self) -> DomainResult<BTreeMap<String, Level>> {
        let rows = sqlx::query_as::<_, (String, String)>("SELECT app_key, access FROM app_levels")
            .fetch_all(&self.pool)
            .await
            .map_err(failed("database.app-levels.list.failed"))?;
        rows.into_iter()
            .map(|(key, access)| {
                let level = Level::parse(&access).ok_or_else(|| invalid("app_levels.access"))?;
                Ok((key, level))
            })
            .collect()
    }

    async fn save_levels(
        &self,
        levels: &BTreeMap<String, Level>,
        audits: &[Audit],
    ) -> DomainResult<()> {
        const KEY: &str = "database.app-levels.save.failed";
        let keys: Vec<&str> = levels.keys().map(String::as_str).collect();
        let access: Vec<&str> = levels.values().map(|level| level.id()).collect();
        let mut tx = self.begin(KEY).await?;
        sqlx::query("DELETE FROM app_levels")
            .execute(&mut *tx)
            .await
            .map_err(failed(KEY))?;
        sqlx::query(
            "INSERT INTO app_levels (app_key, access) \
             SELECT * FROM UNNEST($1::text[], $2::text[])",
        )
        .bind(&keys)
        .bind(&access)
        .execute(&mut *tx)
        .await
        .map_err(failed(KEY))?;
        record(&mut tx, audits, KEY).await?;
        tx.commit().await.map_err(failed(KEY))
    }

    async fn pins(&self, account: Uuid) -> DomainResult<BTreeSet<String>> {
        let keys =
            sqlx::query_scalar::<_, String>("SELECT app_key FROM app_pins WHERE account_id = $1")
                .bind(account)
                .fetch_all(&self.pool)
                .await
                .map_err(failed("database.app-pins.list.failed"))?;
        Ok(keys.into_iter().collect())
    }

    async fn pin(&self, account: Uuid, app: &str, at: Timestamp) -> DomainResult<()> {
        const KEY: &str = "database.app-pins.insert.failed";
        let mut tx = self.begin(KEY).await?;
        lock_plaintext_pins(&mut tx, account, KEY).await?;
        let result = sqlx::query(
            "INSERT INTO app_pins (created_at, account_id, app_key) VALUES ($1, $2, $3) \
             ON CONFLICT DO NOTHING",
        )
        .bind(at.to_sqlx())
        .bind(account)
        .bind(app)
        .execute(&mut *tx)
        .await
        .map_err(failed(KEY))?;
        if result.rows_affected() != 0 {
            advance_plaintext_pins(&mut tx, account, KEY).await?;
        }
        tx.commit().await.map_err(failed(KEY))
    }

    async fn unpin(&self, account: Uuid, app: &str) -> DomainResult<()> {
        const KEY: &str = "database.app-pins.delete.failed";
        let mut tx = self.begin(KEY).await?;
        lock_plaintext_pins(&mut tx, account, KEY).await?;
        let result = sqlx::query("DELETE FROM app_pins WHERE account_id = $1 AND app_key = $2")
            .bind(account)
            .bind(app)
            .execute(&mut *tx)
            .await
            .map_err(failed(KEY))?;
        if result.rows_affected() != 0 {
            advance_plaintext_pins(&mut tx, account, KEY).await?;
        }
        tx.commit().await.map_err(failed(KEY))
    }
    async fn pin_preference(&self, account: Uuid) -> DomainResult<PinPreference> {
        Self::pin_preference(self, account).await
    }

    async fn save_pin_envelope(
        &self,
        account: Uuid,
        expected: i64,
        encrypted: bool,
        envelope: &PinEnvelope,
    ) -> DomainResult<Option<i64>> {
        Self::save_pin_envelope(self, account, expected, encrypted, envelope).await
    }

    async fn finish_pin_migration(
        &self,
        account: Uuid,
        expected: i64,
        kid: &str,
        epoch: i64,
    ) -> DomainResult<bool> {
        Self::finish_pin_migration(self, account, expected, kid, epoch).await
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use headquarter_core::{AppService, AuditAction, BoxError, SystemClock};

    use super::*;
    use crate::{DbConfig, Env, create_pool};

    #[tokio::test]
    #[ignore = "requires Postgres; see the local checks in CLAUDE.md"]
    async fn keeps_levels_audits_and_pins() -> Result<(), BoxError> {
        let pool = create_pool(&DbConfig::parse(&Env::load())?);
        let account = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO auth.users (created_at, updated_at, id, username, display_name, role) \
             VALUES (now(), now(), $1, $2, $3, 'user')",
        )
        .bind(account)
        .bind(format!("app-test-{account}"))
        .bind(vec![0_u8; 16])
        .execute(&pool)
        .await?;
        let repository = Arc::new(SqlxDeviceRepository::new(pool.clone()));
        let key = format!("app-{}", account.simple());
        let file = |access: &str| {
            format!(
                "apps:\n  {key}:\n    name: Test\n    address: http://test\n    access: {access}\n"
            )
        };
        let apps = AppService::new(repository.clone(), Arc::new(SystemClock), None);
        apps.load(&file("public")).await?;
        assert_eq!(repository.levels().await?.get(&key), Some(&Level::Guest));

        let restarted = AppService::new(repository.clone(), Arc::new(SystemClock), None);
        restarted.load(&file("managers")).await?;
        assert_eq!(repository.levels().await?.get(&key), Some(&Level::Manager));
        let details: serde_json::Value = sqlx::query_scalar(
            "SELECT details FROM audit_log WHERE action = $1 AND details->>'app' = $2",
        )
        .bind(AuditAction::AppAccessChanged.id())
        .bind(&key)
        .fetch_one(&pool)
        .await?;
        assert_eq!(
            details,
            serde_json::json!({ "app": key, "from": "public", "to": "managers" })
        );

        repository.pin(account, &key, Timestamp::now()).await?;
        repository.pin(account, &key, Timestamp::now()).await?;
        assert_eq!(
            repository.pins(account).await?,
            BTreeSet::from([key.clone()])
        );
        repository.unpin(account, &key).await?;
        assert!(repository.pins(account).await?.is_empty());
        repository.pin(account, &key, Timestamp::now()).await?;
        sqlx::query("DELETE FROM auth.users WHERE id = $1")
            .bind(account)
            .execute(&pool)
            .await?;
        assert!(
            repository.pins(account).await?.is_empty(),
            "pins go with the account"
        );
        Ok(())
    }
}
