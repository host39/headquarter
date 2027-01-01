//! `ReleaseRepository` on Postgres (`releases`, `release_files`), implemented by the device
//! repository so the command checks reach releases through it.

use std::collections::BTreeSet;
use std::ops::Range;

use async_trait::async_trait;
use headquarter_core::{DomainResult, Release, ReleaseRepository};
use headquarter_protocol::Manifest;
use jiff_sqlx::ToSqlx;

use crate::repositories::devices::sqlx_device_repository::{
    SqlxDeviceRepository, commit, failed, invalid,
};

#[derive(sqlx::FromRow)]
struct ReleaseRow {
    imported_at: jiff_sqlx::Timestamp,
    manifest: Vec<u8>,
    signature: String,
    files: Vec<String>,
}

#[async_trait]
impl ReleaseRepository for SqlxDeviceRepository {
    async fn insert_release(
        &self,
        release: &Release,
        files: &[(String, Vec<u8>)],
    ) -> DomainResult<()> {
        const KEY: &str = "database.releases.insert.failed";
        let mut tx = self.begin(KEY).await?;
        sqlx::query("DELETE FROM releases WHERE version = $1")
            .bind(release.version())
            .execute(&mut *tx)
            .await
            .map_err(failed(KEY))?;
        sqlx::query(
            "INSERT INTO releases (imported_at, version, manifest, signature) \
             VALUES ($1, $2, $3, $4)",
        )
        .bind(release.imported.to_sqlx())
        .bind(release.version())
        .bind(&release.raw)
        .bind(&release.signature)
        .execute(&mut *tx)
        .await
        .map_err(failed(KEY))?;
        for (file, bytes) in files {
            sqlx::query("INSERT INTO release_files (version, file, bytes) VALUES ($1, $2, $3)")
                .bind(release.version())
                .bind(file)
                .bind(bytes)
                .execute(&mut *tx)
                .await
                .map_err(failed(KEY))?;
        }
        commit(tx, KEY).await
    }

    async fn releases(&self) -> DomainResult<Vec<Release>> {
        const KEY: &str = "database.releases.select.failed";
        let rows: Vec<ReleaseRow> = sqlx::query_as(
            "SELECT r.imported_at, r.manifest, r.signature, \
             COALESCE(array_agg(f.file) FILTER (WHERE f.file IS NOT NULL), '{}') AS files \
             FROM releases r LEFT JOIN release_files f ON f.version = r.version \
             GROUP BY r.version",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(failed(KEY))?;
        rows.into_iter()
            .map(|row| {
                let manifest: Manifest = serde_json::from_slice(&row.manifest)
                    .map_err(|_| invalid("releases.manifest"))?;
                Ok(Release {
                    manifest,
                    raw: row.manifest,
                    signature: row.signature,
                    files: row.files.into_iter().collect::<BTreeSet<_>>(),
                    imported: row.imported_at.to_jiff(),
                })
            })
            .collect()
    }

    async fn release_chunk(
        &self,
        version: &str,
        file: &str,
        manifest: &[u8],
        size: usize,
        range: Range<usize>,
    ) -> DomainResult<Option<Vec<u8>>> {
        let integer = |n| i32::try_from(n).map_err(|_| invalid("release-files.range"));
        sqlx::query_scalar(
            "SELECT substring(f.bytes FROM $4 + 1 FOR $5) \
             FROM release_files f JOIN releases r ON r.version = f.version \
             WHERE f.version = $1 AND f.file = $2 AND r.manifest = $3 \
             AND octet_length(f.bytes) = $6",
        )
        .bind(version)
        .bind(file)
        .bind(manifest)
        .bind(integer(range.start)?)
        .bind(integer(range.len())?)
        .bind(integer(size)?)
        .fetch_optional(&self.pool)
        .await
        .map_err(failed("database.release-files.select.failed"))
    }

    async fn delete_release(&self, version: &str) -> DomainResult<()> {
        sqlx::query("DELETE FROM releases WHERE version = $1")
            .bind(version)
            .execute(&self.pool)
            .await
            .map_err(failed("database.releases.delete.failed"))?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use headquarter_core::BoxError;
    use headquarter_protocol::{Artifact, Package};
    use uuid::Uuid;

    use super::*;
    use crate::{DbConfig, Env, create_pool};
    use jiff::Timestamp;

    #[tokio::test]
    #[ignore = "requires Postgres; see the local checks in CLAUDE.md"]
    async fn stores_replaces_and_deletes_a_release() -> Result<(), BoxError> {
        let repository = SqlxDeviceRepository::new(create_pool(&DbConfig::parse(&Env::load())?));
        // A version no test beside this one uses, in the shared database.
        let version = format!("0.0.1-test{}", Uuid::now_v7().simple());
        let manifest = Manifest {
            name: "headquarter-agent".to_owned(),
            version: version.clone(),
            artifacts: vec![Artifact {
                file: "agent.tar.gz".to_owned(),
                kind: Package::Tarball,
                isa: "x86_64".to_owned(),
                arch: None,
                target: "x86_64-unknown-linux-musl".to_owned(),
                sha256: "0".repeat(64),
                size: 3,
            }],
        };
        let release = Release {
            raw: serde_json::to_vec(&manifest)?,
            manifest,
            signature: "signature".to_owned(),
            files: ["agent.tar.gz".to_owned()].into(),
            imported: Timestamp::now(),
        };
        let files = [("agent.tar.gz".to_owned(), vec![1, 2, 3])];
        repository.insert_release(&release, &files).await?;
        // Importing the same version again replaces it.
        repository.insert_release(&release, &files).await?;
        let stored: Vec<Release> = repository
            .releases()
            .await?
            .into_iter()
            .filter(|stored| stored.version() == version)
            .collect();
        assert_eq!(stored.len(), 1);
        assert_eq!(stored[0].manifest, release.manifest);
        assert_eq!(stored[0].raw, release.raw);
        assert_eq!(stored[0].signature, "signature");
        assert_eq!(stored[0].files, release.files);
        let read = async |manifest: &[u8], range| {
            repository
                .release_chunk(&version, "agent.tar.gz", manifest, 3, range)
                .await
        };
        assert_eq!(read(&release.raw, 0..2).await?, Some(vec![1, 2]));
        assert_eq!(read(&release.raw, 2..3).await?, Some(vec![3]));
        assert_eq!(
            repository
                .release_chunk(&version, "other", &release.raw, 3, 0..1)
                .await?,
            None
        );
        assert_eq!(
            repository
                .release_chunk(&version, "agent.tar.gz", &release.raw, 2, 0..1)
                .await?,
            None
        );
        let mut replacement = release.clone();
        replacement.manifest.artifacts[0].sha256 = "1".repeat(64);
        replacement.raw = serde_json::to_vec(&replacement.manifest)?;
        repository
            .insert_release(&replacement, &[("agent.tar.gz".to_owned(), vec![4, 5, 6])])
            .await?;
        assert_eq!(read(&release.raw, 2..3).await?, None);
        assert_eq!(read(&replacement.raw, 2..3).await?, Some(vec![6]));

        repository.delete_release(&version).await?;
        assert_eq!(read(&replacement.raw, 0..1).await?, None);
        assert!(
            repository
                .releases()
                .await?
                .iter()
                .all(|stored| stored.version() != version)
        );
        Ok(())
    }
}
