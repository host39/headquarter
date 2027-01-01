//! Account-owned app pin envelopes. The HTTP boundary validates the current key through RSAuth.

use headquarter_core::{DomainError, DomainResult, PinEnvelope, PinPreference};
use sqlx::{Postgres, Transaction};
use uuid::Uuid;

use crate::repositories::devices::sqlx_device_repository::{SqlxDeviceRepository, failed, invalid};

#[derive(sqlx::FromRow)]
struct Row {
    revision: i64,
    encrypted: bool,
    epoch: Option<i64>,
    version: Option<i32>,
    kid: Option<String>,
    sealed: Option<String>,
    legacy_pins: Vec<String>,
}

impl Row {
    fn preference(self) -> DomainResult<PinPreference> {
        let row = self;
        let envelope = match (row.epoch, row.version, row.kid, row.sealed) {
            (Some(epoch), Some(version), Some(kid), Some(sealed)) => Some(PinEnvelope {
                version,
                epoch,
                kid,
                sealed,
            }),
            (None, None, None, None) if !row.encrypted => None,
            _ => return Err(invalid("app_pin_preferences.envelope")),
        };
        Ok(PinPreference {
            revision: row.revision,
            encrypted: row.encrypted,
            envelope,
            legacy_pins: row.legacy_pins,
        })
    }
}

impl SqlxDeviceRepository {
    pub(super) async fn pin_preference(&self, account: Uuid) -> DomainResult<PinPreference> {
        sqlx::query_as::<_, Row>(
            "SELECT COALESCE(preference.revision, 0) AS revision, \
                    COALESCE(preference.encrypted, false) AS encrypted, \
                    preference.epoch, preference.version, preference.kid, preference.sealed, \
                    CASE WHEN preference.encrypted THEN ARRAY[]::text[] ELSE ARRAY( \
                      SELECT app_key FROM app_pins WHERE account_id = owner.id ORDER BY app_key \
                    ) END AS legacy_pins \
             FROM (VALUES ($1::uuid)) AS owner(id) \
             LEFT JOIN app_pin_preferences AS preference ON preference.account_id = owner.id",
        )
        .bind(account)
        .fetch_one(&self.pool)
        .await
        .map_err(failed("database.app-pins.preference.failed"))?
        .preference()
    }

    /// Stages an initial envelope or replaces an already encrypted one. A stale revision cannot
    /// replace data. All writers, including the legacy pin endpoints, lock this account's row.
    pub(super) async fn save_pin_envelope(
        &self,
        account: Uuid,
        expected: i64,
        encrypted: bool,
        envelope: &PinEnvelope,
    ) -> DomainResult<Option<i64>> {
        const KEY: &str = "database.app-pins.save-envelope.failed";
        let mut tx = self.begin(KEY).await?;
        lock_preference(&mut tx, account, KEY).await?;
        let revision = sqlx::query_scalar(
            "UPDATE app_pin_preferences \
             SET revision = revision + 1, vault_id = $1, \
                 epoch = $3, version = $4, kid = $5, sealed = $6 \
             WHERE account_id = $1 AND revision = $2 AND encrypted = $7 RETURNING revision",
        )
        .bind(account)
        .bind(expected)
        .bind(envelope.epoch)
        .bind(envelope.version)
        .bind(&envelope.kid)
        .bind(&envelope.sealed)
        .bind(encrypted)
        .fetch_optional(&mut *tx)
        .await
        .map_err(failed(KEY))?;
        tx.commit().await.map_err(failed(KEY))?;
        Ok(revision)
    }

    /// Atomically activates the verified envelope and deletes this account's active plaintext.
    pub(super) async fn finish_pin_migration(
        &self,
        account: Uuid,
        expected: i64,
        kid: &str,
        epoch: i64,
    ) -> DomainResult<bool> {
        const KEY: &str = "database.app-pins.finish-migration.failed";
        let mut tx = self.begin(KEY).await?;
        let switched = sqlx::query(
            "UPDATE app_pin_preferences SET encrypted = true \
             WHERE account_id = $1 AND revision = $2 AND kid = $3 AND epoch = $4",
        )
        .bind(account)
        .bind(expected)
        .bind(kid)
        .bind(epoch)
        .execute(&mut *tx)
        .await
        .map_err(failed(KEY))?
        .rows_affected()
            == 1;
        if switched {
            sqlx::query("DELETE FROM app_pins WHERE account_id = $1")
                .bind(account)
                .execute(&mut *tx)
                .await
                .map_err(failed(KEY))?;
        }
        tx.commit().await.map_err(failed(KEY))?;
        Ok(switched)
    }
}

async fn lock_preference(
    tx: &mut Transaction<'_, Postgres>,
    account: Uuid,
    key: &'static str,
) -> DomainResult<bool> {
    sqlx::query("INSERT INTO app_pin_preferences (account_id) VALUES ($1) ON CONFLICT DO NOTHING")
        .bind(account)
        .execute(&mut **tx)
        .await
        .map_err(failed(key))?;
    sqlx::query_scalar("SELECT encrypted FROM app_pin_preferences WHERE account_id = $1 FOR UPDATE")
        .bind(account)
        .fetch_one(&mut **tx)
        .await
        .map_err(failed(key))
}

pub(super) async fn lock_plaintext_pins(
    tx: &mut Transaction<'_, Postgres>,
    account: Uuid,
    key: &'static str,
) -> DomainResult<()> {
    if lock_preference(tx, account, key).await? {
        return Err(DomainError::business_rule(
            "Open your encrypted pins in the portal to make changes.",
            "APP_PINS_ENCRYPTED",
        ));
    }
    Ok(())
}

pub(super) async fn advance_plaintext_pins(
    tx: &mut Transaction<'_, Postgres>,
    account: Uuid,
    key: &'static str,
) -> DomainResult<()> {
    sqlx::query(
        "UPDATE app_pin_preferences SET revision = revision + 1, \
         vault_id = NULL, epoch = NULL, version = NULL, kid = NULL, sealed = NULL \
         WHERE account_id = $1",
    )
    .bind(account)
    .execute(&mut **tx)
    .await
    .map_err(failed(key))?;
    Ok(())
}
