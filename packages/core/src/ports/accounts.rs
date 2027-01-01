//! Accounts port: what the domains ask about an account that is not the caller.

use async_trait::async_trait;
use jiff::Timestamp;
use uuid::Uuid;

use crate::shared::errors::DomainResult;
use crate::shared::types::Level;

/// An account as it is now.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Account {
    pub id: Uuid,
    pub username: String,
    /// `None` while the account may not act: disabled, or waiting for approval.
    pub level: Option<Level>,
    /// Application credentials issued at or before this time have ended.
    pub access_ended_at: Option<Timestamp>,
}

impl Account {
    pub(crate) fn admits(&self, issued_at: Timestamp) -> bool {
        self.level.is_some() && self.access_ended_at.is_none_or(|ended| issued_at > ended)
    }
}

#[async_trait]
pub trait Accounts: Send + Sync {
    /// The accounts with these ids, in any order. Deleted ones are left out.
    async fn accounts(&self, ids: &[Uuid]) -> DomainResult<Vec<Account>>;

    /// Whether the account may act as an administrator now.
    async fn is_administrator(&self, id: Uuid) -> DomainResult<bool> {
        Ok(self
            .accounts(&[id])
            .await?
            .iter()
            .any(|account| account.id == id && account.level == Some(Level::Administrator)))
    }
}
