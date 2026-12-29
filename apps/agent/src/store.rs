//! The state directory ([ADR-009], "Enrollment Flow"): mode `0700`, every file `0600`, written
//! by replacing the whole file so a crash leaves the old or the new content. On Windows the
//! directory's access rules stand in for the modes ([`private`]).
//!
//! - `key.der`: the device's Ed25519 private key (PKCS#8).
//! - `key.next.der`: the next key during a rotation, until the hub accepts it.
//! - `state.json`: the device id, the hub pins and the last settings, so after a reboot without
//!   the hub the agent collects only what was last agreed ([ADR-010]).
//! - `buffer.json`: unsent samples between the runs of a phone's periodic job ([ADR-013]).
//!
//! On Android every file is also sealed with AES-256-GCM under a key the app keeps wrapped by the
//! Android Keystore ([`Seal`]), so a copy of the app's files is useless on another phone.
//!
//! [ADR-009]: https://github.com/host39/headquarter/blob/main/docs/adr/009-device-enrollment-identity-and-trust.md
//! [ADR-010]: https://github.com/host39/headquarter/blob/main/docs/adr/010-consent-and-permission-model.md
//! [ADR-013]: https://github.com/host39/headquarter/blob/main/docs/adr/013-android-agent-without-ui.md

use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use aws_lc_rs::aead::{AES_256_GCM, Aad, NONCE_LEN, Nonce, RandomizedNonceKey};
use headquarter_protocol::{KeyHash, Settings};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::private;

pub const KEY: &str = "key.der";
pub const NEXT_KEY: &str = "key.next.der";
/// A key generated for an enrollment that has not finished.
pub const ENROLL_KEY: &str = "key.enroll.der";
/// Unsent samples of a phone between runs.
pub const BUFFER: &str = "buffer.json";
const STATE: &str = "state.json";

/// The AES-256 key that seals every file of the state directory. Android hands it to the core for
/// each run, unwrapped by a Keystore key that never leaves the phone (ADR-013).
#[derive(Clone)]
pub struct Seal([u8; 32]);

impl Seal {
    pub fn new(key: [u8; 32]) -> Self {
        Self(key)
    }

    fn key(&self) -> io::Result<RandomizedNonceKey> {
        RandomizedNonceKey::new(&AES_256_GCM, &self.0)
            .map_err(|_| io::Error::other("agent.state.seal-key-invalid"))
    }

    /// The nonce followed by the ciphertext and its tag.
    fn close(&self, bytes: &[u8]) -> io::Result<Vec<u8>> {
        let mut sealed = bytes.to_vec();
        let nonce = self
            .key()?
            .seal_in_place_append_tag(Aad::empty(), &mut sealed)
            .map_err(|_| io::Error::other("agent.state.seal-failed"))?;
        let mut file = nonce.as_ref().to_vec();
        file.append(&mut sealed);
        Ok(file)
    }

    fn open(&self, file: &[u8]) -> io::Result<Vec<u8>> {
        let unreadable = || io::Error::new(io::ErrorKind::InvalidData, "agent.state.unsealable");
        if file.len() < NONCE_LEN {
            return Err(unreadable());
        }
        let (nonce, sealed) = file.split_at(NONCE_LEN);
        let nonce = Nonce::try_assume_unique_for_key(nonce).map_err(|_| unreadable())?;
        let mut bytes = sealed.to_vec();
        let length = self
            .key()?
            .open_in_place(nonce, Aad::empty(), &mut bytes)
            .map_err(|_| unreadable())?
            .len();
        bytes.truncate(length);
        Ok(bytes)
    }
}

impl fmt::Debug for Seal {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("Seal(..)")
    }
}

/// What the agent keeps between runs besides its keys.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Saved {
    pub device: Uuid,
    /// The device was enrolled as Read Only, and nobody has ended that here.
    pub read_only: bool,
    /// Hub key hashes the agent accepts.
    pub pins: Vec<KeyHash>,
    /// The last settings the hub sent, with the owner policy.
    pub settings: Settings,
}

pub struct Store {
    directory: PathBuf,
    seal: Option<Seal>,
}

impl Store {
    /// Opens the state directory, creating it with mode `0700`, and tightens its mode if it was
    /// created more open.
    pub fn open(directory: &Path, seal: Option<Seal>) -> io::Result<Self> {
        private::create_directory(directory, 0o700)?;
        private::restrict(directory, 0o700)?;
        Ok(Self {
            directory: directory.to_owned(),
            seal,
        })
    }

    pub fn load(&self) -> io::Result<Option<Saved>> {
        match self.read(STATE)? {
            Some(bytes) => serde_json::from_slice(&bytes)
                .map(Some)
                .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error)),
            None => Ok(None),
        }
    }

    pub fn save(&self, saved: &Saved) -> io::Result<()> {
        let bytes = serde_json::to_vec(saved).map_err(io::Error::other)?;
        self.write(STATE, &bytes)
    }

    /// A file's bytes, or `None` when it does not exist.
    pub fn read(&self, name: &str) -> io::Result<Option<Vec<u8>>> {
        match fs::read(self.directory.join(name)) {
            Ok(bytes) => match &self.seal {
                Some(seal) => seal.open(&bytes).map(Some),
                None => Ok(Some(bytes)),
            },
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error),
        }
    }

    /// Replaces a file: writes a `0600` temporary file, syncs it, and renames it into place.
    pub fn write(&self, name: &str, bytes: &[u8]) -> io::Result<()> {
        let sealed;
        let bytes = match &self.seal {
            Some(seal) => {
                sealed = seal.close(bytes)?;
                &sealed
            }
            None => bytes,
        };
        let temporary = self.directory.join(format!(".{name}.tmp"));
        let mut file = private::create_file(
            OpenOptions::new().create(true).truncate(true),
            &temporary,
            0o600,
        )?;
        private::restrict(&temporary, 0o600)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        fs::rename(&temporary, self.directory.join(name))
    }

    pub fn rename(&self, from: &str, to: &str) -> io::Result<()> {
        fs::rename(self.directory.join(from), self.directory.join(to))
    }

    /// Removes the local enrollment, pending keys and buffered reports without opening them.
    pub fn forget(&self) -> io::Result<()> {
        for name in [STATE, KEY, NEXT_KEY, ENROLL_KEY, BUFFER] {
            self.remove(name)?;
            self.remove(&format!(".{name}.tmp"))?;
        }
        Ok(())
    }

    /// Removes a file; a missing file is fine.
    pub fn remove(&self, name: &str) -> io::Result<()> {
        match fs::remove_file(self.directory.join(name)) {
            Err(error) if error.kind() != io::ErrorKind::NotFound => Err(error),
            _ => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    #[cfg(unix)]
    use std::fs::Permissions;
    #[cfg(unix)]
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    use headquarter_protocol::Policy;

    use super::*;

    #[test]
    fn keeps_files_private_and_round_trips_the_state() {
        let directory = std::env::temp_dir()
            .join(format!("hq-agent-store-{}", Uuid::now_v7()))
            .join("state");
        let store = Store::open(&directory, None).expect("open");
        #[cfg(unix)]
        assert_eq!(
            fs::metadata(&directory).expect("directory").mode() & 0o777,
            0o700
        );
        assert_eq!(store.load().expect("load"), None);
        let saved = Saved {
            read_only: false,
            device: Uuid::from_u128(7),
            pins: vec![KeyHash([3; 32])],
            settings: Settings {
                version: 2,
                interval: 900,
                wait: 45,
                policy: Policy::default(),
                pins: vec![KeyHash([3; 32])],
            },
        };
        store.save(&saved).expect("save");
        assert_eq!(store.load().expect("load"), Some(saved));
        store.write(KEY, b"secret").expect("key");
        #[cfg(unix)]
        assert_eq!(
            fs::metadata(directory.join(KEY)).expect("key").mode() & 0o777,
            0o600
        );
        store.rename(KEY, NEXT_KEY).expect("rename");
        assert_eq!(store.read(KEY).expect("read"), None);
        store.remove(NEXT_KEY).expect("remove");
        store.remove(NEXT_KEY).expect("missing is fine");
        #[cfg(unix)]
        {
            fs::set_permissions(&directory, Permissions::from_mode(0o755)).expect("loosen");
            Store::open(&directory, None).expect("reopen");
            assert_eq!(
                fs::metadata(&directory).expect("directory").mode() & 0o777,
                0o700
            );
        }
        fs::remove_dir_all(directory.parent().expect("parent")).expect("cleanup");
    }

    #[test]
    fn sealed_files_open_only_with_their_key() {
        let directory = std::env::temp_dir().join(format!("hq-agent-sealed-{}", Uuid::now_v7()));
        let store = Store::open(&directory, Some(Seal::new([7; 32]))).expect("open");
        store.write(KEY, b"secret key").expect("write");
        let file = fs::read(directory.join(KEY)).expect("file");
        assert!(!file.windows(6).any(|window| window == b"secret"));
        store.rename(KEY, NEXT_KEY).expect("rename");
        assert_eq!(
            store.read(NEXT_KEY).expect("read"),
            Some(b"secret key".to_vec())
        );
        let other = Store::open(&directory, Some(Seal::new([8; 32]))).expect("open");
        assert_eq!(
            other.read(NEXT_KEY).expect_err("wrong key").kind(),
            io::ErrorKind::InvalidData
        );
        let plain = Store::open(&directory, None).expect("open");
        assert!(
            plain
                .read(NEXT_KEY)
                .expect("read")
                .is_some_and(|bytes| bytes != b"secret key")
        );
        fs::remove_dir_all(&directory).expect("cleanup");
    }
}
