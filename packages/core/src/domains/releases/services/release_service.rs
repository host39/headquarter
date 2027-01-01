//! Release use cases ([ADR-012], "How the Hub Learns About Releases"): the operator imports a
//! signed release, the hub keeps the newest few, shows the latest, and serves their files to
//! active devices on the update endpoint.
//!
//! [ADR-012]: https://github.com/host39/headquarter/blob/main/docs/adr/012-agent-packaging-signing-and-updates.md

use std::collections::BTreeSet;
use std::sync::Arc;

use headquarter_protocol::limits::ARTIFACT_BYTES;
use headquarter_protocol::release::{MANIFEST, SIGNATURE};
use headquarter_protocol::{Download, Keys, Version};
use sha2::{Digest, Sha256};

use crate::domains::devices::{Device, DeviceState};
use crate::domains::releases::entities::Release;
use crate::domains::releases::repositories::ReleaseRepository;
use crate::ports::clock::Clock;
use crate::shared::errors::{DomainError, DomainResult};
use crate::shared::types::{Caller, Level};

/// Releases the hub keeps: the latest, and older ones so agents still on them have a copy of
/// their own release to roll back to.
pub const KEEP: usize = 3;

/// Bound each database result and each buffered chunk per agent.
const CHUNK_BYTES: usize = 256 * 1024;

pub enum ReleaseDownload {
    Inline(Vec<u8>),
    Artifact(ArtifactReader),
}

/// Keeps the approved manifest across reads, without keeping a connection checked out.
pub struct ArtifactReader {
    releases: Arc<dyn ReleaseRepository>,
    version: String,
    file: String,
    manifest: Vec<u8>,
    size: usize,
    offset: usize,
}

impl ArtifactReader {
    pub fn size(&self) -> usize {
        self.size
    }

    pub async fn next_chunk(&mut self) -> DomainResult<Option<Vec<u8>>> {
        if self.offset == self.size {
            return Ok(None);
        }
        let end = (self.offset + CHUNK_BYTES).min(self.size);
        let bytes = self
            .releases
            .release_chunk(
                &self.version,
                &self.file,
                &self.manifest,
                self.size,
                self.offset..end,
            )
            .await?
            .filter(|chunk| chunk.len() == end - self.offset)
            .ok_or_else(|| DomainError::not_found("Release file", self.file.clone()))?;
        self.offset = end;
        Ok(Some(bytes))
    }
}

#[derive(Clone)]
pub struct ReleaseService {
    releases: Arc<dyn ReleaseRepository>,
    clock: Arc<dyn Clock>,
    keys: Keys,
}

impl ReleaseService {
    /// `keys` are the release keys built into the agents ([`Keys::builtin`]).
    pub fn new(releases: Arc<dyn ReleaseRepository>, clock: Arc<dyn Clock>, keys: Keys) -> Self {
        Self {
            releases,
            clock,
            keys,
        }
    }

    /// Imports a release for the operator: `manifest` and `signature` as published, and any of
    /// its artifacts (file name and bytes). Each artifact must match the manifest's size and
    /// SHA-256. Older releases beyond [`KEEP`] are deleted.
    pub async fn import(
        &self,
        manifest: Vec<u8>,
        signature: String,
        files: Vec<(String, Vec<u8>)>,
    ) -> DomainResult<Release> {
        let verified = self
            .keys
            .verify(&manifest, &signature)
            .map_err(|error| DomainError::validation(format!("{error}.")))?;
        let mut names = BTreeSet::new();
        for (name, bytes) in &files {
            let artifact = verified.file(name).ok_or_else(|| {
                DomainError::validation(format!("{name} is not in release {}.", verified.version))
            })?;
            let sha256: String = Sha256::digest(bytes)
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect();
            if artifact.size != bytes.len() as u64 || artifact.sha256 != sha256 {
                return Err(DomainError::validation(format!(
                    "{name} does not match the signed manifest."
                )));
            }
            names.insert(name.clone());
        }
        let release = Release {
            manifest: verified,
            raw: manifest,
            signature,
            files: names,
            imported: self.clock.now(),
        };
        self.releases.insert_release(&release, &files).await?;
        let stored = newest_first(self.releases.releases().await?);
        for old in stored.iter().skip(KEEP) {
            self.releases.delete_release(old.version()).await?;
        }
        Ok(release)
    }

    /// Releases on the hub, newest first, for anyone signed in.
    pub async fn list(&self, caller: &Caller) -> DomainResult<Vec<Release>> {
        if caller.level() < Level::User {
            return Err(DomainError::forbidden("Sign in to see agent releases."));
        }
        Ok(newest_first(self.releases.releases().await?))
    }

    /// The newest release on the hub.
    pub async fn latest(&self) -> DomainResult<Option<Release>> {
        Ok(latest(self.releases.releases().await?))
    }

    /// A file of a release for an active device's agent: the manifest, its signature or an
    /// artifact the hub holds.
    pub async fn download(
        &self,
        device: &Device,
        request: &Download,
    ) -> DomainResult<ReleaseDownload> {
        if device.state != DeviceState::Active {
            return Err(DomainError::forbidden(
                "Only active devices download agent releases.",
            ));
        }
        let missing = || DomainError::not_found("Release file", request.file.clone());
        let release = self
            .releases
            .releases()
            .await?
            .into_iter()
            .find(|release| release.version() == request.version)
            .ok_or_else(missing)?;
        match request.file.as_str() {
            MANIFEST => Ok(ReleaseDownload::Inline(release.raw)),
            SIGNATURE => Ok(ReleaseDownload::Inline(release.signature.into_bytes())),
            file if release.files.contains(file) => {
                let size = release
                    .manifest
                    .file(file)
                    .and_then(|artifact| usize::try_from(artifact.size).ok())
                    .filter(|size| (1..=ARTIFACT_BYTES).contains(size))
                    .ok_or_else(missing)?;
                Ok(ReleaseDownload::Artifact(ArtifactReader {
                    releases: self.releases.clone(),
                    version: request.version.clone(),
                    file: request.file.clone(),
                    manifest: release.raw,
                    size,
                    offset: 0,
                }))
            }
            _ => Err(missing()),
        }
    }
}

/// The newest of `releases`.
pub fn latest(releases: Vec<Release>) -> Option<Release> {
    newest_first(releases).into_iter().next()
}

fn newest_first(mut releases: Vec<Release>) -> Vec<Release> {
    releases.sort_by_cached_key(|release| std::cmp::Reverse(Version::parse(release.version())));
    releases
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use headquarter_protocol::Platform;
    use minisign::{KeyAlgorithm, KeyPair};
    use serde_json::json;
    use uuid::Uuid;

    use super::*;
    use crate::testing::{FixedClock, MemoryDevices};

    fn release(pair: &KeyPair, version: &str, bytes: &[u8]) -> (Vec<u8>, String) {
        let sha256: String = Sha256::digest(bytes)
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        let manifest = serde_json::to_vec(&json!({
            "name": "headquarter-agent",
            "version": version,
            "artifacts": [
                {"file": "agent.deb", "kind": "deb", "isa": "x86_64", "arch": "amd64",
                 "target": "x86_64-unknown-linux-musl", "sha256": sha256, "size": bytes.len()},
                {"file": "agent.apk", "kind": "apk", "isa": "mips", "arch": "mips_24kc",
                 "target": "mips-unknown-linux-musl", "sha256": "0".repeat(64), "size": 1}
            ]
        }))
        .expect("json");
        let signature = minisign::sign(None, &pair.sk, Cursor::new(&manifest), Some("t"), None)
            .expect("sign")
            .into_string();
        (manifest, signature)
    }

    fn service(pair: &KeyPair) -> (ReleaseService, Arc<MemoryDevices>) {
        let repository = Arc::new(MemoryDevices::default());
        let keys = Keys::parse(&pair.pk.to_box().expect("box").into_string()).expect("keys");
        let service = ReleaseService::new(repository.clone(), Arc::new(FixedClock::new()), keys);
        (service, repository)
    }

    fn device(state: DeviceState) -> Device {
        let mut device = crate::testing::device(Platform::Linux);
        device.state = state;
        device
    }

    fn download(version: &str, file: &str) -> Download {
        Download {
            version: version.to_owned(),
            file: file.to_owned(),
            sent: 0,
        }
    }

    #[tokio::test]
    async fn imports_only_signed_matching_files_and_keeps_the_newest() {
        let pair = KeyPair::generate_unencrypted_keypair(KeyAlgorithm::Ed25519).expect("pair");
        let (service, _) = service(&pair);
        let (manifest, signature) = release(&pair, "0.2.0", b"deb bytes");

        let other = KeyPair::generate_unencrypted_keypair(KeyAlgorithm::Ed25519).expect("pair");
        let (_, foreign) = release(&other, "0.2.0", b"deb bytes");
        assert!(matches!(
            service.import(manifest.clone(), foreign, Vec::new()).await,
            Err(DomainError::Validation { .. })
        ));
        let tampered = vec![("agent.deb".to_owned(), b"deb bytez".to_vec())];
        assert!(
            service
                .import(manifest.clone(), signature.clone(), tampered)
                .await
                .is_err()
        );
        let unknown = vec![("other.deb".to_owned(), b"deb bytes".to_vec())];
        assert!(
            service
                .import(manifest.clone(), signature.clone(), unknown)
                .await
                .is_err()
        );

        let files = vec![("agent.deb".to_owned(), b"deb bytes".to_vec())];
        let imported = service
            .import(manifest.clone(), signature.clone(), files)
            .await
            .expect("import");
        assert_eq!(imported.files, BTreeSet::from(["agent.deb".to_owned()]));

        for version in ["0.1.0", "0.3.0-rc.1", "0.3.0", "0.10.0"] {
            let (manifest, signature) = release(&pair, version, b"x");
            service
                .import(manifest, signature, Vec::new())
                .await
                .expect("import");
        }
        let admin = Caller::Account {
            id: Uuid::now_v7(),
            level: Level::Administrator,
        };
        let versions: Vec<String> = service
            .list(&admin)
            .await
            .expect("list")
            .iter()
            .map(|release| release.version().to_owned())
            .collect();
        assert_eq!(versions, ["0.10.0", "0.3.0", "0.3.0-rc.1"]);
        assert!(service.list(&Caller::Guest).await.is_err());
        let latest = service.latest().await.expect("latest").expect("one");
        assert!(latest.newer_than("0.3.0") && !latest.newer_than("0.10.0"));
    }

    #[tokio::test]
    async fn reads_exact_chunks_and_stops_when_the_manifest_changes() {
        let pair = KeyPair::generate_unencrypted_keypair(KeyAlgorithm::Ed25519).expect("pair");
        let (service, _) = service(&pair);
        let import = async |bytes: Vec<u8>| {
            let (manifest, signature) = release(&pair, "0.2.0", &bytes);
            service
                .import(manifest, signature, vec![("agent.deb".to_owned(), bytes)])
                .await
                .expect("import");
        };
        let open = async || {
            let active = device(DeviceState::Active);
            let request = download("0.2.0", "agent.deb");
            let ReleaseDownload::Artifact(reader) =
                service.download(&active, &request).await.expect("download")
            else {
                panic!("expected an artifact");
            };
            reader
        };
        let mut bytes = vec![1; CHUNK_BYTES];
        bytes.extend([2, 3]);
        import(bytes).await;
        let mut reader = open().await;
        assert_eq!(reader.size(), CHUNK_BYTES + 2);
        assert_eq!(
            reader.next_chunk().await.expect("first"),
            Some(vec![1; CHUNK_BYTES])
        );
        assert_eq!(reader.next_chunk().await.expect("last"), Some(vec![2, 3]));
        assert!(reader.next_chunk().await.expect("end").is_none());

        let mut reader = open().await;
        assert!(reader.next_chunk().await.expect("first").is_some());
        import(vec![4; CHUNK_BYTES + 2]).await;
        assert!(matches!(
            reader.next_chunk().await,
            Err(DomainError::EntityNotFound { .. })
        ));
    }

    #[tokio::test]
    async fn serves_files_to_active_devices_only() {
        let pair = KeyPair::generate_unencrypted_keypair(KeyAlgorithm::Ed25519).expect("pair");
        let (service, _) = service(&pair);
        let (manifest, signature) = release(&pair, "0.2.0", b"deb bytes");
        let files = vec![("agent.deb".to_owned(), b"deb bytes".to_vec())];
        service
            .import(manifest.clone(), signature.clone(), files)
            .await
            .expect("import");
        let active = device(DeviceState::Active);
        let get = async |file: &str| service.download(&active, &download("0.2.0", file)).await;
        assert!(
            matches!(get(MANIFEST).await, Ok(ReleaseDownload::Inline(bytes)) if bytes == manifest)
        );
        assert!(
            matches!(get(SIGNATURE).await, Ok(ReleaseDownload::Inline(bytes)) if bytes == signature.as_bytes())
        );
        let ReleaseDownload::Artifact(mut reader) = get("agent.deb").await.expect("deb") else {
            panic!("expected an artifact");
        };
        assert_eq!(
            reader.next_chunk().await.expect("chunk").as_deref(),
            Some(b"deb bytes".as_slice())
        );
        assert!(reader.next_chunk().await.expect("end").is_none());
        // Listed but not imported, and not listed at all.
        for file in ["agent.apk", "other"] {
            assert!(matches!(
                get(file).await,
                Err(DomainError::EntityNotFound { .. })
            ));
        }
        assert!(
            service
                .download(&active, &download("0.3.0", MANIFEST))
                .await
                .is_err()
        );
        assert!(matches!(
            service
                .download(&device(DeviceState::Pending), &download("0.2.0", MANIFEST))
                .await,
            Err(DomainError::Forbidden { .. })
        ));
    }
}
