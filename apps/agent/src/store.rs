//! The state directory ([ADR-009], "Enrollment Flow"): mode `0700`, every file `0600`, written
//! by replacing the whole file so a crash leaves the old or the new content.
//!
//! - `key.der`: the device's Ed25519 private key (PKCS#8).
//! - `key.next.der`: the next key during a rotation, until the hub accepts it.
//! - `state.json`: the device id, the hub pins and the last settings, so after a reboot without
//!   the hub the agent collects only what was last agreed ([ADR-010]).
//!
//! [ADR-009]: https://github.com/host39/headquarter/blob/main/docs/adr/009-device-enrollment-identity-and-trust.md
//! [ADR-010]: https://github.com/host39/headquarter/blob/main/docs/adr/010-consent-and-permission-model.md

use std::fs::{self, DirBuilder, OpenOptions, Permissions};
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use headquarter_protocol::{KeyHash, Settings};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

pub const KEY: &str = "key.der";
pub const NEXT_KEY: &str = "key.next.der";
/// A key generated for an enrollment that has not finished.
pub const ENROLL_KEY: &str = "key.enroll.der";
const STATE: &str = "state.json";

/// What the agent keeps between runs besides its keys.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Saved {
    pub device: Uuid,
    /// Hub key hashes the agent accepts.
    pub pins: Vec<KeyHash>,
    /// The last settings the hub sent, with the owner policy.
    pub settings: Settings,
}

pub struct Store {
    directory: PathBuf,
}

impl Store {
    /// Opens the state directory, creating it with mode `0700`, and tightens its mode if it was
    /// created more open.
    pub fn open(directory: &Path) -> io::Result<Self> {
        DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(directory)?;
        fs::set_permissions(directory, Permissions::from_mode(0o700))?;
        Ok(Self {
            directory: directory.to_owned(),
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
            Ok(bytes) => Ok(Some(bytes)),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error),
        }
    }

    /// Replaces a file: writes a `0600` temporary file, syncs it, and renames it into place.
    pub fn write(&self, name: &str, bytes: &[u8]) -> io::Result<()> {
        let temporary = self.directory.join(format!(".{name}.tmp"));
        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&temporary)?;
        file.set_permissions(Permissions::from_mode(0o600))?;
        file.write_all(bytes)?;
        file.sync_all()?;
        fs::rename(&temporary, self.directory.join(name))
    }

    pub fn rename(&self, from: &str, to: &str) -> io::Result<()> {
        fs::rename(self.directory.join(from), self.directory.join(to))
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
    use std::os::unix::fs::MetadataExt;

    use headquarter_protocol::Policy;

    use super::*;

    #[test]
    fn keeps_files_private_and_round_trips_the_state() {
        let directory = std::env::temp_dir()
            .join(format!("hq-agent-store-{}", Uuid::now_v7()))
            .join("state");
        let store = Store::open(&directory).expect("open");
        assert_eq!(
            fs::metadata(&directory).expect("directory").mode() & 0o777,
            0o700
        );
        assert_eq!(store.load().expect("load"), None);
        let saved = Saved {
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
        let mode = fs::metadata(directory.join(KEY)).expect("key").mode();
        assert_eq!(mode & 0o777, 0o600);
        store.rename(KEY, NEXT_KEY).expect("rename");
        assert_eq!(store.read(KEY).expect("read"), None);
        store.remove(NEXT_KEY).expect("remove");
        store.remove(NEXT_KEY).expect("missing is fine");
        fs::set_permissions(&directory, Permissions::from_mode(0o755)).expect("loosen");
        Store::open(&directory).expect("reopen");
        assert_eq!(
            fs::metadata(&directory).expect("directory").mode() & 0o777,
            0o700
        );
        fs::remove_dir_all(directory.parent().expect("parent")).expect("cleanup");
    }
}
