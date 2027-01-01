//! The accounts port over RSAuth.

use async_trait::async_trait;
use headquarter_core::{Account, Accounts, DomainError, DomainResult};
use headquarter_middleware::{RsAuth, level_of};
use rsauth::UserId;
use uuid::Uuid;

pub struct AuthAccounts(pub RsAuth);

#[async_trait]
impl Accounts for AuthAccounts {
    async fn accounts(&self, ids: &[Uuid]) -> DomainResult<Vec<Account>> {
        let ids: Vec<UserId> = ids.iter().copied().map(UserId::from).collect();
        let users = self
            .0
            .service()
            .users(&ids)
            .await
            .map_err(|error| DomainError::internal("api.accounts.read.failed", error))?;
        Ok(users
            .into_iter()
            .map(|user| Account {
                id: user.id.as_uuid(),
                level: user.is_active().then(|| level_of(user.role)),
                username: user.username.as_str().to_owned(),
                access_ended_at: user.access_ended_at,
            })
            .collect())
    }
}
