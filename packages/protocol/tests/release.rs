//! Release manifests verify only with a trusted key, and versions order by semver.

use std::io::Cursor;

use headquarter_protocol::release::{MANIFEST, SIGNATURE};
use headquarter_protocol::{Keys, Package, ReleaseError, Version, newer};
use minisign::{KeyAlgorithm, KeyPair};
use serde_json::json;

fn sign(pair: &KeyPair, bytes: &[u8]) -> String {
    minisign::sign(None, &pair.sk, Cursor::new(bytes), Some("test"), None)
        .expect("sign")
        .into_string()
}

fn keys(pair: &KeyPair) -> Keys {
    Keys::parse(&pair.pk.to_box().expect("box").into_string()).expect("keys")
}

fn manifest(version: &str) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "name": "headquarter-agent",
        "version": version,
        "artifacts": [
            {"file": "headquarter-agent-0.2.0-x86_64.tar.gz", "kind": "tarball", "isa": "x86_64",
             "target": "x86_64-unknown-linux-musl", "sha256": "a".repeat(64), "size": 10},
            {"file": "headquarter-agent_0.2.0_amd64.deb", "kind": "deb", "isa": "x86_64",
             "arch": "amd64", "target": "x86_64-unknown-linux-musl", "sha256": "b".repeat(64), "size": 20},
            {"file": "headquarter-agent_0.2.0_mips_24kc.apk", "kind": "apk", "isa": "mips",
             "arch": "mips_24kc", "target": "mips-unknown-linux-musl", "sha256": "c".repeat(64), "size": 30},
            {"file": "headquarter-agent-0.2.0-arm64-v8a.apk", "kind": "android", "isa": "aarch64",
             "arch": "arm64-v8a", "target": "aarch64-linux-android", "sha256": "d".repeat(64), "size": 40},
            {"file": "headquarter-agent-0.2.0-x64.exe", "kind": "exe", "isa": "x86_64",
             "arch": "x64", "target": "x86_64-pc-windows-msvc", "sha256": "e".repeat(64), "size": 50},
            {"file": "headquarter-agent-0.2.0-arm64.pkg", "kind": "pkg", "isa": "aarch64",
             "arch": "arm64", "target": "aarch64-apple-darwin", "sha256": "f".repeat(64), "size": 60}
        ]
    }))
    .expect("json")
}

#[test]
fn verifies_with_either_algorithm_and_only_with_a_trusted_key() {
    for algorithm in [KeyAlgorithm::Ed25519, KeyAlgorithm::SlhDsa] {
        let pair = KeyPair::generate_unencrypted_keypair(algorithm).expect("pair");
        let bytes = manifest("0.2.0");
        let signature = sign(&pair, &bytes);
        let release = keys(&pair).verify(&bytes, &signature).expect("verified");
        assert_eq!(release.version, "0.2.0");
        let deb = release.artifact(Package::Deb, "amd64").expect("deb");
        assert_eq!(deb.size, 20);
        assert_eq!(
            release.artifact(Package::Tarball, "x86_64").map(|a| a.size),
            Some(10)
        );
        assert!(release.artifact(Package::Apk, "mipsel_24kc").is_none());
        assert_eq!(
            release
                .artifact(Package::Android, "arm64-v8a")
                .map(|a| a.size),
            Some(40)
        );
        assert!(release.artifact(Package::Apk, "arm64-v8a").is_none());
        assert_eq!(
            release.artifact(Package::Exe, "x64").map(|a| a.size),
            Some(50)
        );
        assert_eq!(
            release.artifact(Package::Pkg, "arm64").map(|a| a.size),
            Some(60)
        );

        let mut tampered = bytes.clone();
        let at = tampered.len() - 5;
        tampered[at] ^= 1;
        assert_eq!(
            keys(&pair).verify(&tampered, &signature),
            Err(ReleaseError::Signature)
        );
        let other = KeyPair::generate_unencrypted_keypair(KeyAlgorithm::Ed25519).expect("pair");
        assert_eq!(
            keys(&other).verify(&bytes, &signature),
            Err(ReleaseError::Signature)
        );
    }
}

#[test]
fn trusts_nothing_without_a_key_and_checks_the_manifest() {
    let pair = KeyPair::generate_unencrypted_keypair(KeyAlgorithm::Ed25519).expect("pair");
    let bytes = manifest("0.2.0");
    assert_eq!(
        Keys::parse("untrusted comment: none\n")
            .expect("empty")
            .verify(&bytes, &sign(&pair, &bytes)),
        Err(ReleaseError::NoKey)
    );
    // The built-in key file always parses.
    let _ = Keys::builtin();

    let bad = |value: serde_json::Value| {
        let bytes = serde_json::to_vec(&value).expect("json");
        keys(&pair).verify(&bytes, &sign(&pair, &bytes))
    };
    let artifact = |file: &str, sha256: String, size: u64| {
        json!({"name": "headquarter-agent", "version": "1.0.0", "artifacts": [
            {"file": file, "kind": "tarball", "isa": "x86_64", "target": "t", "sha256": sha256, "size": size}
        ]})
    };
    assert!(bad(artifact("ok.tar.gz", "a".repeat(64), 1)).is_ok());
    for value in [
        artifact("../etc/passwd", "a".repeat(64), 1),
        artifact(MANIFEST, "a".repeat(64), 1),
        artifact(SIGNATURE, "a".repeat(64), 1),
        artifact("ok.tar.gz", "A".repeat(64), 1),
        artifact("ok.tar.gz", "a".repeat(63), 1),
        artifact("ok.tar.gz", "a".repeat(64), 0),
        artifact("ok.tar.gz", "a".repeat(64), 1 << 40),
        json!({"name": "other", "version": "1.0.0", "artifacts": []}),
        json!({"name": "headquarter-agent", "version": "1.0", "artifacts": []}),
    ] {
        assert!(
            matches!(bad(value.clone()), Err(ReleaseError::Manifest(_))),
            "{value}"
        );
    }
}

#[test]
fn orders_versions_by_semver() {
    let ordered = [
        "0.1.0",
        "0.1.1-alpha",
        "0.1.1-alpha.1",
        "0.1.1-alpha.beta",
        "0.1.1-beta.2",
        "0.1.1-beta.11",
        "0.1.1-rc.1",
        "0.1.1",
        "0.2.0",
        "0.10.0",
        "1.0.0",
    ];
    for pair in ordered.windows(2) {
        assert!(newer(pair[1], pair[0]), "{} > {}", pair[1], pair[0]);
        assert!(!newer(pair[0], pair[1]));
    }
    assert!(!newer("0.1.0", "0.1.0"));
    for invalid in [
        "1",
        "1.2",
        "1.2.3.4",
        "01.2.3",
        "1.2.3+build",
        "1.2.3-",
        "1.2.3-a..b",
    ] {
        assert_eq!(Version::parse(invalid), None, "{invalid}");
    }
    assert_eq!(
        Version::parse("1.2.3-rc.1").map(|v| v.to_string()),
        Some("1.2.3-rc.1".to_owned())
    );
}
