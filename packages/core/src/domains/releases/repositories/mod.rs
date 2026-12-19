//! Persistence port of the releases domain. Device repositories implement it too, so the command
//! checks reach releases through them.

use async_trait::async_trait;

use crate::domains::releases::entities::Release;
use crate::shared::errors::DomainResult;

#[async_trait]
pub trait ReleaseRepository: Send + Sync {
    /// Stores `release` and the bytes of `files` (file name and bytes) in one transaction,
    /// replacing a stored release of the same version.
    async fn insert_release(
        &self,
        release: &Release,
        files: &[(String, Vec<u8>)],
    ) -> DomainResult<()>;
    /// Every release, without file bytes, in no particular order.
    async fn releases(&self) -> DomainResult<Vec<Release>>;
    /// The bytes of one artifact.
    async fn release_file(&self, version: &str, file: &str) -> DomainResult<Option<Vec<u8>>>;
    /// Deletes a release and its files; a missing one is fine.
    async fn delete_release(&self, version: &str) -> DomainResult<()>;
}
