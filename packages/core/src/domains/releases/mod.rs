//! `releases`: signed agent releases the hub mirrors for its agents ([ADR-012]). The hub checks
//! every release against the release keys before it keeps or announces it, but holds no key and
//! cannot make one up: each agent checks the same signature again.
//!
//! [ADR-012]: https://github.com/host39/headquarter/blob/main/docs/adr/012-agent-packaging-signing-and-updates.md

pub mod entities;
pub mod repositories;
pub mod services;

pub use crate::domains::releases::entities::Release;
pub use crate::domains::releases::repositories::ReleaseRepository;
pub use crate::domains::releases::services::{
    ArtifactReader, KEEP, ReleaseDownload, ReleaseService, latest,
};
