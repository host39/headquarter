//! The hub's device listener keys (ADR-009, "Hub Identity"): Ed25519 key pairs in files outside
//! the database, so a database backup never holds them. The current key lives at
//! `DEVICE_KEY_FILE` and is created on first start; during a rotation the next key lives next to
//! it with a `.next` suffix. The listener serves the current key's certificate, and completing a
//! rotation switches it without a restart.

use std::ffi::OsString;
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, PoisonError, RwLock};

use headquarter_core::{BoxError, HubKeys, Pins};
use headquarter_protocol::KeyHash;
use ring::rand::SystemRandom;
use ring::signature::Ed25519KeyPair;
use rustls::crypto::CryptoProvider;
use rustls::pki_types::PrivateKeyDer;
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;

use crate::helpers::certificate::{pin, self_signed};

pub struct HubKeyFiles {
    path: PathBuf,
    next_path: PathBuf,
    provider: Arc<CryptoProvider>,
    keys: RwLock<Keys>,
}

struct Keys {
    current: Loaded,
    next: Option<Loaded>,
}

#[derive(Clone)]
struct Loaded {
    pin: KeyHash,
    certified: Arc<CertifiedKey>,
}

impl HubKeyFiles {
    /// Reads the keys at `path` (creating the current key, mode `0600` in a `0700` directory,
    /// when there is none) and the next key of an unfinished rotation.
    pub fn open(path: &Path, provider: Arc<CryptoProvider>) -> io::Result<Self> {
        let mut next_path = OsString::from(path);
        next_path.push(".next");
        let next_path = PathBuf::from(next_path);
        let current = match read_key(path) {
            Ok(document) => document,
            Err(error) if error.kind() == io::ErrorKind::NotFound => create(path)?,
            Err(error) => return Err(error),
        };
        let next = match read_key(&next_path) {
            Ok(document) => Some(load(document, &provider)?),
            Err(error) if error.kind() == io::ErrorKind::NotFound => None,
            Err(error) => return Err(error),
        };
        let current = load(current, &provider)?;
        Ok(Self {
            path: path.to_owned(),
            next_path,
            provider,
            keys: RwLock::new(Keys { current, next }),
        })
    }

    fn read(&self) -> std::sync::RwLockReadGuard<'_, Keys> {
        self.keys.read().unwrap_or_else(PoisonError::into_inner)
    }

    fn write(&self) -> std::sync::RwLockWriteGuard<'_, Keys> {
        self.keys.write().unwrap_or_else(PoisonError::into_inner)
    }
}

impl HubKeys for HubKeyFiles {
    fn pins(&self) -> Pins {
        let keys = self.read();
        Pins {
            current: keys.current.pin,
            next: keys.next.as_ref().map(|next| next.pin),
        }
    }

    fn start(&self) -> Result<KeyHash, BoxError> {
        let mut keys = self.write();
        let next = load(create(&self.next_path)?, &self.provider)?;
        let pin = next.pin;
        keys.next = Some(next);
        Ok(pin)
    }

    fn complete(&self) -> Result<KeyHash, BoxError> {
        let mut keys = self.write();
        let next = keys.next.clone().ok_or("no rotation in progress")?;
        // `rename` replaces the old key file in one step.
        fs::rename(&self.next_path, &self.path)?;
        keys.current = next;
        keys.next = None;
        tracing::info!(path = %self.path.display(), "api.hub-key.rotated");
        Ok(keys.current.pin)
    }

    fn cancel(&self) -> Result<(), BoxError> {
        let mut keys = self.write();
        fs::remove_file(&self.next_path)?;
        keys.next = None;
        Ok(())
    }
}

impl ResolvesServerCert for HubKeyFiles {
    fn resolve(&self, _hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(self.read().current.certified.clone())
    }
}

impl fmt::Debug for HubKeyFiles {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("HubKeyFiles")
            .field("path", &self.path)
            .field("pins", &self.pins())
            .finish_non_exhaustive()
    }
}

/// Check the permissions of the same file that supplies the key bytes.
fn read_key(path: &Path) -> io::Result<Vec<u8>> {
    let mut file = fs::File::open(path)?;
    if file.metadata()?.permissions().mode() & 0o077 != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "Only the owner may access {}. Use mode 0600 or 0400.",
                path.display()
            ),
        ));
    }
    let mut document = Vec::new();
    file.read_to_end(&mut document)?;
    Ok(document)
}

/// Loads a PKCS#8 Ed25519 key and its self-signed certificate.
fn load(document: Vec<u8>, provider: &CryptoProvider) -> io::Result<Loaded> {
    let invalid = || io::Error::new(io::ErrorKind::InvalidData, "not an Ed25519 PKCS#8 key");
    let pair = Ed25519KeyPair::from_pkcs8(&document).map_err(|_| invalid())?;
    let certificate = self_signed(&pair, "headquarter");
    let pin = pin(&certificate).ok_or_else(invalid)?;
    let key = provider
        .key_provider
        .load_private_key(PrivateKeyDer::Pkcs8(document.into()))
        .map_err(|_| invalid())?;
    Ok(Loaded {
        pin,
        certified: Arc::new(CertifiedKey::new(vec![certificate], key)),
    })
}

/// Writes a new key to `path` (mode `0600`, its directory `0700`) and returns it.
fn create(path: &Path) -> io::Result<Vec<u8>> {
    if let Some(directory) = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(directory)?;
    }
    let document = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new())
        .map_err(|_| io::Error::other("the OS random generator failed"))?;
    // `create_new` fails instead of overwriting a key another process wrote meanwhile.
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(document.as_ref())?;
    file.sync_all()?;
    tracing::info!(path = %path.display(), "api.hub-key.created");
    Ok(document.as_ref().to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch() -> PathBuf {
        std::env::temp_dir().join(format!("headquarter-key-{}", uuid::Uuid::now_v7()))
    }

    fn provider() -> Arc<CryptoProvider> {
        Arc::new(rustls::crypto::aws_lc_rs::default_provider())
    }

    #[test]
    fn creates_the_key_once_and_keeps_its_pin() {
        let directory = scratch();
        let path = directory.join("keys/device.der");
        let first = HubKeyFiles::open(&path, provider())
            .expect("created")
            .pins();
        assert_eq!(first.next, None);
        let again = HubKeyFiles::open(&path, provider()).expect("read").pins();
        assert_eq!(again, first);
        let mode = |path: &Path| fs::metadata(path).expect("metadata").permissions().mode();
        assert_eq!(mode(&path) & 0o777, 0o600);
        assert_eq!(mode(path.parent().expect("directory")) & 0o777, 0o700);
        fs::remove_dir_all(directory).expect("cleanup");
    }

    #[test]
    fn rotates_and_survives_a_restart_in_between() {
        let directory = scratch();
        let path = directory.join("device.der");
        let keys = HubKeyFiles::open(&path, provider()).expect("created");
        let first = keys.pins().current;
        let next = keys.start().expect("started");
        assert_ne!(next, first);
        // A restart during the rotation keeps both keys.
        let keys = HubKeyFiles::open(&path, provider()).expect("reopened");
        assert_eq!(
            keys.pins(),
            Pins {
                current: first,
                next: Some(next)
            }
        );
        assert_eq!(keys.complete().expect("completed"), next);
        assert_eq!(keys.pins().next, None);
        assert!(!directory.join("device.der.next").exists());
        assert_eq!(
            HubKeyFiles::open(&path, provider())
                .expect("reopened")
                .pins()
                .current,
            next
        );

        keys.start().expect("started again");
        keys.cancel().expect("cancelled");
        assert_eq!(keys.pins().next, None);
        assert!(keys.cancel().is_err());
        fs::remove_dir_all(directory).expect("cleanup");
    }

    #[test]
    fn both_keys_must_be_private_and_can_be_read_only() {
        let directory = scratch();
        let path = directory.join("device.der");
        let keys = HubKeyFiles::open(&path, provider()).expect("created");
        keys.start().expect("started");
        for key in [&path, &keys.next_path] {
            for mode in [0o640, 0o604, 0o620, 0o601] {
                fs::set_permissions(key, fs::Permissions::from_mode(mode)).expect("share");
                let error = HubKeyFiles::open(&path, provider()).expect_err("shared key");
                assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
            }
            fs::set_permissions(key, fs::Permissions::from_mode(0o400)).expect("owner only");
        }
        let reopened = HubKeyFiles::open(&path, provider()).expect("read-only keys");
        assert_eq!(reopened.pins(), keys.pins());
        fs::remove_dir_all(directory).expect("cleanup");
    }

    #[test]
    fn refuses_a_file_that_is_not_a_key() {
        let directory = scratch();
        fs::create_dir_all(&directory).expect("directory");
        let path = directory.join("device.der");
        fs::write(&path, b"not a key").expect("write");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("owner only");
        let error = HubKeyFiles::open(&path, provider()).expect_err("invalid");
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        fs::remove_dir_all(directory).expect("cleanup");
    }
}
