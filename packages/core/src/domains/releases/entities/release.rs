//! A verified agent release on the hub.

use std::collections::BTreeSet;

use chrono::{DateTime, Utc};
use headquarter_protocol::{Manifest, newer};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Release {
    /// The manifest, verified against the release keys when it was imported.
    pub manifest: Manifest,
    /// The signed bytes of `release.json`, served to agents as they are.
    pub raw: Vec<u8>,
    /// The `.minisig` file's text.
    pub signature: String,
    /// Artifacts of the manifest the hub holds; an import may leave out platforms no device uses.
    pub files: BTreeSet<String>,
    pub imported: DateTime<Utc>,
}

impl Release {
    pub fn version(&self) -> &str {
        &self.manifest.version
    }

    /// Whether an agent of version `agent` is older than this release: Needs Update.
    pub fn newer_than(&self, agent: &str) -> bool {
        newer(self.version(), agent)
    }
}
