//! The hub's device listener key (ADR-009, "Hub Identity"): an Ed25519 key pair the hub makes on
//! first start and keeps in a file outside the database, so a database backup never holds it.
//! Every enrollment token carries its pin; the device listener (#26) serves it.

use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::Path;

use headquarter_protocol::KeyHash;
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair};
use sha2::{Digest, Sha256};

/// The DER prefix of an Ed25519 Subject Public Key Info (RFC 8410); the 32-byte key follows.
const ED25519_SPKI: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];

/// Reads the PKCS#8 key at `path`, or creates it (mode `0600`, its directory `0700`) when there
/// is none, and returns its pin: the SHA-256 of its Subject Public Key Info.
pub fn pin(path: &Path) -> io::Result<KeyHash> {
    let document = match fs::read(path) {
        Ok(document) => document,
        Err(error) if error.kind() == io::ErrorKind::NotFound => create(path)?,
        Err(error) => return Err(error),
    };
    let pair = Ed25519KeyPair::from_pkcs8(&document)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "not an Ed25519 PKCS#8 key"))?;
    let mut spki = Sha256::new();
    spki.update(ED25519_SPKI);
    spki.update(pair.public_key().as_ref());
    Ok(KeyHash(spki.finalize().into()))
}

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
    tracing::info!(path = %path.display(), "api.device-key.created");
    Ok(document.as_ref().to_vec())
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use super::*;

    fn scratch() -> std::path::PathBuf {
        std::env::temp_dir().join(format!("headquarter-key-{}", uuid::Uuid::now_v7()))
    }

    #[test]
    fn creates_the_key_once_and_keeps_its_pin() {
        let directory = scratch();
        let path = directory.join("keys/device.der");
        let first = pin(&path).expect("created");
        assert_eq!(pin(&path).expect("read"), first);
        let mode = |path: &Path| fs::metadata(path).expect("metadata").permissions().mode();
        assert_eq!(mode(&path) & 0o777, 0o600);
        assert_eq!(mode(path.parent().expect("directory")) & 0o777, 0o700);
        fs::remove_dir_all(directory).expect("cleanup");
    }

    #[test]
    fn hashes_the_subject_public_key_info() {
        let document = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).expect("key");
        let pair = Ed25519KeyPair::from_pkcs8(document.as_ref()).expect("parse");
        let directory = scratch();
        fs::create_dir_all(&directory).expect("directory");
        let path = directory.join("device.der");
        fs::write(&path, document.as_ref()).expect("write");
        let spki = [ED25519_SPKI.as_slice(), pair.public_key().as_ref()].concat();
        assert_eq!(spki.len(), 44);
        let expected: [u8; 32] = Sha256::digest(&spki).into();
        assert_eq!(pin(&path).expect("pin"), KeyHash(expected));
        fs::remove_dir_all(directory).expect("cleanup");
    }

    #[test]
    fn refuses_a_file_that_is_not_a_key() {
        let directory = scratch();
        fs::create_dir_all(&directory).expect("directory");
        let path = directory.join("device.der");
        fs::write(&path, b"not a key").expect("write");
        assert_eq!(
            pin(&path).expect_err("invalid").kind(),
            io::ErrorKind::InvalidData
        );
        fs::remove_dir_all(directory).expect("cleanup");
    }
}
