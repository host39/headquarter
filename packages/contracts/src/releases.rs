//! Agent releases the hub holds (`/api/v1/releases`, ADR-012).

use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

/// One signed agent release on the hub, newest first in lists.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(test, derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "camelCase")]
pub struct ReleaseDto {
    pub version: String,
    /// The newest release on the hub; agents on older versions show Needs Update.
    pub latest: bool,
    pub imported_at: String,
    pub artifacts: Vec<ReleaseArtifactDto>,
}

/// One file of a release.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(test, derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "camelCase")]
pub struct ReleaseArtifactDto {
    pub file: String,
    pub kind: ReleasePackage,
    pub isa: String,
    /// The Debian or OpenWrt package architecture, the Android ABI, or the Windows or macOS
    /// architecture; `null` for a tarball.
    pub arch: Option<String>,
    pub size: u64,
    /// The hub holds the file, so devices of this platform can update through it.
    pub mirrored: bool,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(test, derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "lowercase")]
pub enum ReleasePackage {
    Tarball,
    Deb,
    /// An OpenWrt package.
    Apk,
    /// An Android app for one ABI.
    Android,
    /// The Windows program.
    Exe,
    /// A macOS installer package.
    Pkg,
}
