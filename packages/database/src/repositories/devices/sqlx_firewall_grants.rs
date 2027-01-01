//! Device authorization metadata. Row locks serialize grant updates with ownership changes.

use headquarter_core::{
    Audit, Device, DomainError, DomainResult, FirewallGrantChange, FirewallReadGrant,
    FirewallReadGrants, FirewallReadScope, StoredFirewallGrants,
};
use jiff_sqlx::ToSqlx;
use sqlx::{Postgres, Transaction};
use uuid::Uuid;

use crate::repositories::devices::sqlx_device_repository::{
    SqlxDeviceRepository, commit, failed, record,
};
use crate::types::DbPool;

#[derive(sqlx::FromRow)]
struct GrantRow {
    revision: i64,
    device_revision: i32,
    grantee_id: Option<Uuid>,
    issued_at: Option<jiff_sqlx::Timestamp>,
    expires_at: Option<jiff_sqlx::Timestamp>,
    policy_read: bool,
    activity_read: bool,
    destinations: bool,
    policy_destinations: bool,
    management_consent: bool,
}

pub(super) async fn read(
    pool: &DbPool,
    device: Uuid,
    owner: Uuid,
    grantee: Option<Uuid>,
) -> DomainResult<Option<StoredFirewallGrants>> {
    const KEY: &str = "database.firewall-grants.read.failed";
    let rows = sqlx::query_as::<_, GrantRow>(
        "SELECT d.firewall_grant_revision AS revision, \
         d.revision AS device_revision, \
         g.grantee_id, g.issued_at, g.expires_at, \
         COALESCE(g.policy_read, false) AS policy_read, \
         COALESCE(g.activity_read, false) AS activity_read, \
         COALESCE(g.destinations, false) AS destinations, \
         COALESCE(g.policy_destinations, false) AS policy_destinations, \
         COALESCE(g.management_consent, false) AS management_consent \
         FROM devices d LEFT JOIN firewall_read_grants g ON d.id = g.device_id \
           AND ($3::uuid IS NULL OR g.grantee_id = $3) \
         WHERE d.id = $1 AND d.owner_id = $2 ORDER BY g.grantee_id",
    )
    .bind(device)
    .bind(owner)
    .bind(grantee)
    .fetch_all(pool)
    .await
    .map_err(failed(KEY))?;
    let Some(first) = rows.first() else {
        return Ok(None);
    };
    let (device_revision, revision) = (first.device_revision, first.revision);
    let entries = rows
        .into_iter()
        .filter_map(|row| row.grantee_id.map(|grantee| (row, grantee)))
        .map(|(row, grantee)| {
            let issued_at = row.issued_at.ok_or_else(|| {
                DomainError::internal(KEY, "A stored firewall grant is missing its issuance time")
            })?;
            Ok(FirewallReadGrant {
                grantee,
                scope: FirewallReadScope {
                    policy: row.policy_read,
                    activity: row.activity_read,
                    destinations: row.destinations,
                    policy_destinations: row.policy_destinations,
                    management: row.management_consent,
                },
                issued_at: issued_at.into(),
                expires_at: row.expires_at.map(Into::into),
            })
        })
        .collect::<DomainResult<_>>()?;
    Ok(Some(StoredFirewallGrants {
        device_revision,
        grants: FirewallReadGrants { revision, entries },
    }))
}

pub(super) async fn change(
    repository: &SqlxDeviceRepository,
    device: &Device,
    expected_revision: i64,
    change: FirewallGrantChange,
    audit: &Audit,
) -> DomainResult<Option<i64>> {
    const KEY: &str = "database.firewall-grants.write.failed";
    let Some(owner) = device.owner else {
        return Ok(None);
    };
    let mut tx = repository.begin(KEY).await?;
    let revision: Option<i64> = sqlx::query_scalar(
        "SELECT firewall_grant_revision FROM devices \
         WHERE id = $1 AND owner_id = $2 AND revision = $3 \
           AND firewall_grant_revision = $4 \
           AND (NOT $5 OR (state = 'active' AND platform = 'linux')) FOR UPDATE",
    )
    .bind(device.id)
    .bind(owner)
    .bind(device.revision)
    .bind(expected_revision)
    .bind(matches!(change, FirewallGrantChange::Set(_)))
    .fetch_optional(&mut *tx)
    .await
    .map_err(failed(KEY))?;
    let Some(revision) = revision else {
        return Ok(None);
    };
    let changed = match change {
        FirewallGrantChange::Set(grant) => {
            set(&mut tx, device.id, grant, KEY).await?;
            true
        }
        FirewallGrantChange::Revoke(grantee) => {
            sqlx::query("DELETE FROM firewall_read_grants WHERE device_id = $1 AND grantee_id = $2")
                .bind(device.id)
                .bind(grantee)
                .execute(&mut *tx)
                .await
                .map_err(failed(KEY))?
                .rows_affected()
                != 0
        }
    };
    if !changed {
        return Ok(Some(revision));
    }
    record(&mut tx, std::slice::from_ref(audit), KEY).await?;
    let revision = sqlx::query_scalar("SELECT firewall_grant_revision FROM devices WHERE id = $1")
        .bind(device.id)
        .fetch_one(&mut *tx)
        .await
        .map_err(failed(KEY))?;
    commit(tx, KEY).await?;
    Ok(Some(revision))
}

async fn set(
    tx: &mut Transaction<'_, Postgres>,
    device: Uuid,
    grant: FirewallReadGrant,
    key: &'static str,
) -> DomainResult<()> {
    sqlx::query(
        "INSERT INTO firewall_read_grants \
         (device_id, grantee_id, issued_at, expires_at, policy_read, activity_read, destinations, \
          policy_destinations, management_consent) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) \
         ON CONFLICT (device_id, grantee_id) DO UPDATE SET issued_at = EXCLUDED.issued_at, \
         expires_at = EXCLUDED.expires_at, policy_read = EXCLUDED.policy_read, \
         activity_read = EXCLUDED.activity_read, destinations = EXCLUDED.destinations, \
         policy_destinations = EXCLUDED.policy_destinations, management_consent = EXCLUDED.management_consent",
    )
    .bind(device)
    .bind(grant.grantee)
    .bind(grant.issued_at.to_sqlx())
    .bind(grant.expires_at.map(ToSqlx::to_sqlx))
    .bind(grant.scope.policy)
    .bind(grant.scope.activity)
    .bind(grant.scope.destinations)
    .bind(grant.scope.policy_destinations)
    .bind(grant.scope.management)
    .execute(&mut **tx)
    .await
    .map_err(|error| {
        if error
            .as_database_error()
            .and_then(|error| error.constraint())
            == Some("firewall_read_grants_grantee_id_fkey")
        {
            DomainError::validation("The grantee account no longer exists.").with_field("grantee")
        } else {
            failed(key)(error)
        }
    })?;
    Ok(())
}
