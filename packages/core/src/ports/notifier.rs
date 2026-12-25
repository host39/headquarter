//! Notifier port: a channel that brings alerts to people.

use async_trait::async_trait;

use crate::shared::errors::DomainResult;

/// What a channel sends.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Message {
    /// One line.
    pub title: String,
    pub text: String,
    /// Holds a critical alert.
    pub urgent: bool,
}

#[async_trait]
pub trait Notifier: Send + Sync {
    /// Its name in the database, the API and the job list, such as `email`.
    fn channel(&self) -> &'static str;

    /// Sends `message`. An error never holds a password or token.
    async fn send(&self, message: &Message) -> DomainResult<()>;
}
