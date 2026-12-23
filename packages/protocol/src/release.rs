//! Signed agent releases ([ADR-012]): the manifest `release.json` that lists every artifact of a
//! release with its SHA-256 and size, the minisign signature over it, and the release keys both
//! the hub and the agent check it with. Nothing the hub says decides whether bytes are genuine:
//! the keys are compiled in from `release.pub`, which the hub cannot change.
//!
//! [ADR-012]: https://github.com/host39/headquarter/blob/main/docs/adr/012-agent-packaging-signing-and-updates.md

use std::cmp::Ordering;
use std::fmt;

use minisign_verify::{PublicKey, Signature};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::limits::ARTIFACT_BYTES;
use crate::value::version;

/// The manifest's file name in a release and on the update endpoint.
pub const MANIFEST: &str = "release.json";

/// The signature's file name in a release and on the update endpoint.
pub const SIGNATURE: &str = "release.json.minisig";

/// The package name every manifest carries.
const NAME: &str = "headquarter-agent";

/// The public release keys built into the hub and the agent: the current key and, during a
/// rotation, the next. An empty file trusts no release.
const BUILTIN: &str = include_str!("../release.pub");

/// `release.json`: one release and every artifact in it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Manifest {
    pub name: String,
    pub version: String,
    pub artifacts: Vec<Artifact>,
}

/// One file of a release.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Artifact {
    pub file: String,
    pub kind: Package,
    /// `x86_64`, `aarch64`, `armv7`, `mipsel` or `mips`.
    pub isa: String,
    /// The Debian or OpenWrt package architecture, or the Android ABI (`arm64-v8a`,
    /// `armeabi-v7a`, `x86_64`), `x64` or `arm64` for Windows, `x86_64` or `arm64` for macOS; none
    /// for a tarball.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arch: Option<String>,
    /// The Rust target the binary was built for.
    pub target: String,
    /// Lowercase hex.
    pub sha256: String,
    pub size: u64,
}

/// How an artifact installs.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Package {
    /// The binary with the systemd units and `install.sh`, installed by replacing the file.
    Tarball,
    Deb,
    /// An OpenWrt package (apk-tools).
    Apk,
    /// An Android app for one ABI, installed through `PackageInstaller` ([ADR-013]).
    ///
    /// [ADR-013]: https://github.com/host39/headquarter/blob/main/docs/adr/013-android-agent-without-ui.md
    Android,
    /// The Windows program itself, which installs and replaces its own file ([ADR-016]).
    ///
    /// [ADR-016]: https://github.com/host39/headquarter/blob/main/docs/adr/016-windows-agent.md
    Exe,
    /// A macOS installer package ([ADR-017]).
    ///
    /// [ADR-017]: https://github.com/host39/headquarter/blob/main/docs/adr/017-macos-agent.md
    Pkg,
}

/// Why a release was not accepted.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum ReleaseError {
    #[error("this build trusts no release key")]
    NoKey,
    #[error("the release signature is not from a trusted release key")]
    Signature,
    #[error("the release manifest is invalid: {0}")]
    Manifest(String),
}

/// The trusted release keys.
#[derive(Clone, Debug)]
pub struct Keys(Vec<PublicKey>);

impl Keys {
    /// The keys built from `release.pub`.
    pub fn builtin() -> Self {
        // The file is checked by this crate's tests, so it always parses.
        Self::parse(BUILTIN).expect("release.pub holds minisign public keys")
    }

    /// Reads minisign public keys, one base64 key per line; `untrusted comment:` lines and empty
    /// lines are skipped.
    pub fn parse(text: &str) -> Result<Self, ReleaseError> {
        text.lines()
            .map(str::trim)
            .filter(|line| !line.is_empty() && !line.starts_with("untrusted comment:"))
            .map(|line| PublicKey::from_base64(line).map_err(|_| ReleaseError::NoKey))
            .collect::<Result<Vec<_>, _>>()
            .map(Self)
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// The manifest, if `signature` (a `.minisig` file's text) is a valid signature over
    /// `manifest` by one of the keys and the manifest is well formed. Only prehashed signatures
    /// are accepted, the minisign default.
    pub fn verify(&self, manifest: &[u8], signature: &str) -> Result<Manifest, ReleaseError> {
        if self.0.is_empty() {
            return Err(ReleaseError::NoKey);
        }
        let signature = Signature::decode(signature).map_err(|_| ReleaseError::Signature)?;
        if !self
            .0
            .iter()
            .any(|key| key.verify(manifest, &signature, false).is_ok())
        {
            return Err(ReleaseError::Signature);
        }
        let manifest: Manifest = serde_json::from_slice(manifest)
            .map_err(|error| ReleaseError::Manifest(error.to_string()))?;
        manifest.validate()?;
        Ok(manifest)
    }
}

impl Manifest {
    fn validate(&self) -> Result<(), ReleaseError> {
        let invalid = |what: &str| Err(ReleaseError::Manifest(what.to_owned()));
        if self.name != NAME {
            return invalid("not a headquarter-agent release");
        }
        if Version::parse(&self.version).is_none() {
            return invalid("version");
        }
        for (index, artifact) in self.artifacts.iter().enumerate() {
            if !file_name(&artifact.file)
                || artifact.file == MANIFEST
                || artifact.file == SIGNATURE
                || self.artifacts[..index]
                    .iter()
                    .any(|other| other.file == artifact.file)
            {
                return invalid("artifact file name");
            }
            if artifact.sha256.len() != 64
                || !artifact
                    .sha256
                    .bytes()
                    .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
            {
                return invalid("artifact sha256");
            }
            if artifact.size == 0 || artifact.size > ARTIFACT_BYTES as u64 {
                return invalid("artifact size");
            }
            if (artifact.kind == Package::Tarball) != artifact.arch.is_none() {
                return invalid("artifact arch");
            }
        }
        Ok(())
    }

    /// The artifact of `kind` for `arch`: the ISA for a tarball, the package architecture for a
    /// `.deb`, OpenWrt `.apk`, `.exe` or `.pkg`, the ABI for an Android app.
    pub fn artifact(&self, kind: Package, arch: &str) -> Option<&Artifact> {
        self.artifacts.iter().find(|artifact| {
            artifact.kind == kind
                && match kind {
                    Package::Tarball => artifact.isa == arch,
                    Package::Deb
                    | Package::Apk
                    | Package::Android
                    | Package::Exe
                    | Package::Pkg => artifact.arch.as_deref() == Some(arch),
                }
        })
    }

    pub fn file(&self, file: &str) -> Option<&Artifact> {
        self.artifacts.iter().find(|artifact| artifact.file == file)
    }
}

/// A file name a release may carry: 1 to 128 bytes of ASCII letters, digits, `.`, `_`, `-` and
/// `+`, not starting with a dot.
pub fn file_name(name: &str) -> bool {
    (1..=128).contains(&name.len())
        && !name.starts_with('.')
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-' | b'+'))
}

/// A semantic version (`1.2.3`, `1.2.3-rc.1`), ordered by semver precedence. Build metadata
/// (`+...`) is not allowed, so two versions that compare equal are the same string.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Version {
    core: [u64; 3],
    pre: Vec<String>,
}

impl Version {
    pub fn parse(text: &str) -> Option<Self> {
        version(text, "version").ok()?;
        let (core, pre) = match text.split_once('-') {
            Some((core, pre)) => (core, pre.split('.').map(str::to_owned).collect()),
            None => (text, Vec::new()),
        };
        let mut numbers = core.split('.').map(|part| {
            let numeric = !part.is_empty()
                && (part == "0" || !part.starts_with('0'))
                && part.bytes().all(|byte| byte.is_ascii_digit());
            numeric.then(|| part.parse().ok()).flatten()
        });
        let core = [numbers.next()??, numbers.next()??, numbers.next()??];
        let valid_pre = pre.iter().all(|part: &String| {
            !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_alphanumeric())
        });
        (numbers.next().is_none() && valid_pre).then_some(Self { core, pre })
    }
}

impl Ord for Version {
    fn cmp(&self, other: &Self) -> Ordering {
        let pre = match (self.pre.is_empty(), other.pre.is_empty()) {
            (true, true) => Ordering::Equal,
            (true, false) => Ordering::Greater,
            (false, true) => Ordering::Less,
            (false, false) => {
                let part = |left: &String, right: &String| match (
                    left.parse::<u64>(),
                    right.parse::<u64>(),
                ) {
                    (Ok(left), Ok(right)) => left.cmp(&right),
                    (Ok(_), Err(_)) => Ordering::Less,
                    (Err(_), Ok(_)) => Ordering::Greater,
                    (Err(_), Err(_)) => left.cmp(right),
                };
                self.pre
                    .iter()
                    .zip(&other.pre)
                    .map(|(left, right)| part(left, right))
                    .find(|order| order.is_ne())
                    .unwrap_or_else(|| self.pre.len().cmp(&other.pre.len()))
            }
        };
        self.core.cmp(&other.core).then(pre)
    }
}

impl PartialOrd for Version {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl fmt::Display for Version {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let [major, minor, patch] = self.core;
        write!(formatter, "{major}.{minor}.{patch}")?;
        if !self.pre.is_empty() {
            write!(formatter, "-{}", self.pre.join("."))?;
        }
        Ok(())
    }
}

/// Whether `candidate` is a newer version than `current`; `false` when either does not parse.
pub fn newer(candidate: &str, current: &str) -> bool {
    match (Version::parse(candidate), Version::parse(current)) {
        (Some(candidate), Some(current)) => candidate > current,
        _ => false,
    }
}
