# ADR-012: Agent Packaging, Signing, and Updates

## Status

Accepted (recommended default from the #23 research; the owner may still change it). Two points are marked **Awaiting the owner** below.

## Context

The agent is one static Rust binary per target ([ADR-007](./007-agent-language-and-footprint.md)): `x86_64`, `aarch64`, `armv7`, and, best effort, `mips` and `mipsel`, all musl. It runs on Linux servers and on OpenWrt routers from 25.12 on, which install packages with apk (apk-tools 3) instead of opkg. Routers in the supported class have 16 MB of flash and 128 MB of RAM.

Earlier decisions set these constraints:

- **The hub must not be able to push code.** Agent updates are verified on the device against a release key that is not on the hub ([ADR-009](./009-device-enrollment-identity-and-trust.md)). A compromised hub must not own every device.
- **Updates are a write capability.** `agent.update` is off until both the device policy and the owner allow it, and Read Only devices are updated by the operating system's package manager instead ([ADR-010](./010-consent-and-permission-model.md)).
- **The update check sits outside the versioned agent protocol,** so an agent left behind by a hub upgrade can still update ([ADR-008](./008-agent-transport-and-wire-protocol.md)).
- **No date checks.** Routers often boot without a correct clock, so ADR-009 ignores certificate dates. Update verification must not depend on the clock either.
- **Self-hosted, often offline.** Devices may reach the hub but not the internet.

Issue #23 asks for the package formats per platform, the oldest OpenWrt release, signing, the update path, rollback, where releases are published, and how the hub learns the latest version.

## Decision

### Package Formats

| Platform | Format | Contents | Service |
| --- | --- | --- | --- |
| Debian, Ubuntu, Raspberry Pi OS | `.deb` for `amd64`, `arm64`, `armhf` (`dpkg-deb`, `scripts/agent-deb.sh`) | Binary, systemd units, example config, system user | Hardened systemd unit |
| Other Linux distributions with systemd | `.tar.gz` per ISA (`x86_64`, `aarch64`, `armv7`) | Binary, the same systemd units, `install.sh` | Same unit, installed by the script |
| OpenWrt 25.12 and newer | `.apk` (apk-tools 3) per OpenWrt package architecture, in a signed feed | Binary, procd init script, UCI config, `keep.d` entry | procd with respawn |

- **One binary per ISA, repackaged per OpenWrt architecture.** OpenWrt names architectures by CPU (`mips_24kc` for ath79, `mipsel_24kc` for MT7621 and MT76x8, `aarch64_cortex-a53` for MediaTek Filogic, `aarch64_generic`, `arm_cortex-a7_neon-vfpv4` for IPQ40xx, `x86_64`, and others). A static musl binary runs on every CPU of its ISA, so each listed architecture gets a package holding the same bytes. #29 keeps the list and maps each name to an ISA.
- **Oldest OpenWrt release: 25.12.0.** 24.10 and opkg are not supported. They are added only if a real roadblock appears, as #14 says.
- **No `.rpm` in the first release.** The tarball covers Fedora, Arch and others. An `.rpm` (cargo-generate-rpm) is a small follow-up if someone needs it.
- **No package for systems without systemd or procd** in the first release. The binary runs anywhere, but no other init system gets a service file yet.

### Service Files

- **systemd (Linux).** The agent runs as its own system user, not root: `DynamicUser=no` with a `sysusers.d` entry, `StateDirectory` for the key and state file (mode `0700`), `ProtectSystem=strict`, `ProtectHome=read-only` (`yes` would hide `/home` from disk use), `PrivateTmp=yes`, `NoNewPrivileges=yes`, an empty `CapabilityBoundingSet` (collectors that need more add only what they need in #28), `RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK`, `SystemCallFilter=@system-service`, `MemoryDenyWriteExecute=yes`, `LockPersonality=yes`, `Restart=on-failure`. #13 measured what the collectors in #28 need: no capability at all; the exceptions are documented in the unit and in the [agent README](../../apps/agent/README.md#hardening).
- **Updates run in a separate root unit.** An unprivileged agent cannot install packages. The agent writes a request into its state directory; a `.path` unit starts `headquarter-agent-update.service`, a root oneshot that runs `headquarter-agent update-apply`. That process verifies the request again on its own (it trusts nothing the unprivileged agent says), installs, checks health and rolls back. Being its own unit, it survives the restart of the agent's service.
- **procd (OpenWrt).** `USE_PROCD=1`, `procd_set_param respawn` with a threshold, config in `/etc/config/headquarter-agent` (UCI), which is also the device policy ceiling from ADR-010. The agent runs as root on OpenWrt in the first release: #14 reads WireGuard peers over generic netlink, which needs `CAP_NET_ADMIN`, and the write capabilities of #30 change UCI files (the other collectors read world-readable files and need no ubus). #30 kept one root process (see the agent README). The updater runs as a separate procd instance or a detached process; #31, which adds it, confirms which one survives the agent's restart.

### Release Signing

- **One offline Ed25519 release key in the minisign format is the root of agent updates.** Each release has one manifest, `release.json`, that lists the version, every artifact with its SHA-256 and size, and the ISA or OpenWrt architecture it is for. The manifest is signed with minisign (`release.json.minisig`). One signature covers every artifact of the release, so artifacts from different releases cannot be mixed.
- **The agent embeds the public keys** (the current key and, during a rotation, the next one) and verifies with [`minisign-verify`](https://docs.rs/minisign-verify), a zero-dependency crate with its own Ed25519 and BLAKE2b code. It does not use the hub's TLS pins, the hub's database or anything the hub sends to decide whether bytes are genuine.
- **The OpenWrt feed also needs an apk key** (EC P-256 in PEM, SEC1 form), because apk-tools 3 refuses packages and indexes that are not signed by a key in `/etc/apk/keys/`. The feed index and each package are signed with it. This key only satisfies apk; the agent's own update check still requires the minisign manifest.
- **Where the keys live. Awaiting the owner.** Recommended default: both private keys are secrets of a GitHub Actions `release` environment that requires the owner's approval and runs only for protected `v*` tags. The hub never holds either key. The stronger option is that the owner signs on their own machine after CI builds; it removes GitHub from the trust root but adds a manual step to every release.
- **Provenance and SBOM for people, not for agents.** The release workflow adds GitHub artifact attestations (Sigstore, SLSA build provenance) for every artifact and a CycloneDX SBOM (cargo-cyclonedx) attested to the release. Anyone can check them with `gh attestation verify`. Agents do not verify Sigstore: it needs X.509 chains, a transparency log, valid clocks and online access, which routers lack, and it would add far more than the 0.5 MB the whole agent costs.
- **Dependency list in the binary.** Builds use cargo-auditable, which embeds the dependency list in a linker section (the project states under 4 to 5 KiB), so `cargo audit bin`, Trivy or Syft can check an installed agent. #29's size budget includes it; drop it from MIPS builds if the budget fails.
- **Key rotation.** A release can carry a next key beside the current one. After every supported agent has run that release, the next release is signed with the new key and the old one is dropped. Before 1.0.0 there is no transition period beyond that. apk keys rotate the same way through the package, which installs the next PEM before the feed switches.

### Reproducible Builds

- Release binaries build from a pinned nightly (ADR-007), a pinned Zig, `Cargo.lock` with `--locked`, `--remap-path-prefix` for the source and registry paths, and `SOURCE_DATE_EPOCH` set to the tag's commit time for every archive and package timestamp.
- #29 builds each target twice in separate jobs and fails when the binaries differ. Packages (`.deb`, `.apk`, `.tar.gz`) are reproducible as best effort: their timestamps follow `SOURCE_DATE_EPOCH`, but byte equality was not tested here.
- Reproducibility lets the owner rebuild a tag locally and compare hashes with the release before signing, which is what makes the offline signing option above practical.

### Publishing

- **GitHub Releases** hold every artifact, `release.json`, its `.minisig`, the checksums, the SBOM and the attestations. This repository is public, so no credentials are needed to download.
- **The OpenWrt apk feed** is a static tree on GitHub Pages of this repository: `<base>/25.12/<arch>/packages.adb` plus the `.apk` files, keeping the current and the previous release so a rollback can reinstall it. Users add the PEM to `/etc/apk/keys/` and the URL to `/etc/apk/repositories.d/customfeeds.list`.
- **No apt repository in the first release. Awaiting the owner.** The `.deb` is installed with `apt install ./headquarter-agent_<version>_<arch>.deb`. A signed apt repository would add an OpenPGP key and a third signed tree for convenience only; the hub-driven update covers the rest. Read Only Debian devices are updated by a person with the same `apt install` command, which is the operating system's package manager as ADR-010 requires. Add a repository later if people ask for unattended upgrades.

### How the Hub Learns About Releases

- **Update check on the hub, off or on by the operator.** When on, the hub downloads `release.json` and its signature from the latest GitHub Release once a day, verifies the signature with the same public keys the agent has, and stores the manifest. When off, or on a hub without internet access, an administrator uploads a release bundle (the manifest, its signature and the artifacts) in the portal. Either way the hub verifies the manifest before showing it, so a wrong download cannot announce a fake version.
- **The hub mirrors artifacts.** It downloads the artifacts the manifest lists for the ISAs and OpenWrt architectures of enrolled devices and serves them to agents. Devices then need to reach only the hub, not the internet. The mirror needs no trust: every byte is checked on the device against the signed manifest.
- **The update endpoint sits outside the versioned prefix,** at `/agent/update` on the device listener, with the same mutual TLS as the rest of the device API (ADR-009). It returns the target manifest and its signature and serves the artifacts. Its shape must stay stable across protocol versions, because an agent that got 426 from `/agent/v{N}` still needs it.
- **The hub shows the version** each agent reports, the latest verified release, and Needs Update. Starting an update is the `agent.update` write capability from ADR-010 and goes to the audit log.

### Update Path

1. An administrator starts an update for one device or a set of devices. The hub sends the command only to devices whose effective policy allows `agent.update` (ADR-010); Ask Me waits for the owner.
2. The agent fetches the manifest and signature from `/agent/update` and verifies the signature with its embedded keys. It refuses a manifest whose version is lower than or equal to its own (no downgrades, see Rollback), and a manifest that lacks an artifact for its own platform.
3. It downloads its artifact (the `.deb`, the `.apk` for its OpenWrt architecture, or the tarball's binary), checks size and SHA-256 against the manifest, and stores it in a temporary directory (RAM on OpenWrt).
4. The updater (the root unit on Linux, a detached process on OpenWrt) verifies the manifest signature and hash again, keeps the currently installed package file or binary for rollback, and installs through the platform's installer: `apt install ./file.deb` on Debian, `apk add` on OpenWrt (which also checks the apk signature against `/etc/apk/keys/`), and an atomic replace (write beside, `fsync`, `rename`) for tarball installs. The package's own scripts restart the service.
5. **Health gate.** The new agent writes a health marker with its version after its first successful authenticated poll. The updater waits up to 10 minutes. If the marker appears, it deletes the rollback copy and the agent reports the new version. If not, it rolls back.
6. **Rollback.** The updater reinstalls the kept previous package or binary (on OpenWrt it may reinstall the previous release from the feed instead, which keeps two copies off the flash) and restarts the service. The restored agent reports Update Rolled Back with the reason, and the hub records it in the audit log. The previous version is the only downgrade the agent ever installs, and only within its own update.
7. Each step reports progress as a command result (ADR-008), so the portal shows Downloading, Installing, Waiting for Health, Done, or Rolled Back.

The package manager path and the hub-driven path install the same signed artifacts. A device whose owner set Read Only, or which has `agent.update` off, keeps updating only through `apk upgrade` from the feed or `apt install` by a person.

### OpenWrt Firmware Upgrades

- A sysupgrade wipes packages that were installed by hand and keeps only listed configuration files. The package installs a `/lib/upgrade/keep.d/headquarter-agent` entry that keeps the UCI config, the agent's key and state, the apk PEM and the feed line. After a sysupgrade the agent is gone, but reinstalling it from the feed resumes with the same identity, without re-enrollment.
- Whether attended sysupgrade (ASU, `owut`) carries packages from a third-party feed into its custom image was not confirmed. If it does not, the portal shows the device as Offline after a firmware upgrade until the agent is reinstalled; #14 documents the steps.

### Flash Budget on Routers

- An update needs room for the new package next to the old one only briefly: the download goes to RAM (`/tmp`), and apk writes the new files over the old ones. The rollback copy stays in RAM, not on flash. Peak extra flash use is expected to be about one compressed binary (roughly 0.5 MB), not measured on a real overlay.
- If the overlay lacks that space, the agent refuses the update before downloading and reports Not Enough Space with the numbers.

### As Built in #31

These defaults were taken while building the update path; the owner may change them.

- **Releases reach the hub by an operator command,** `server release <directory>` with the manifest, its signature and the artifacts. The daily check of GitHub Releases and the portal upload come later (no portal in this phase). The hub stores the bundle in Postgres and keeps the three newest releases.
- **The public keys live in `packages/protocol/release.pub`,** compiled into the agent and the hub. It holds no key until the owner adds one, so until then every manifest is refused. The verifier also accepts minisign's post-quantum SLH-DSA keys and never legacy (unhashed) signatures.
- **The rollback copy of a package is the running release from the hub.** The agent fetches and checks it with the new one; an update is refused when the hub no longer holds the running release. Tarball installs keep a copy of the binary. On OpenWrt both copies stay in RAM, with the spool, the updater's directory and the `uci` save directory below `/var/run/headquarter-agent`: another local user can create anything in `/tmp` first, but nothing in `/var/run`, which root makes at boot. The agent and the updater write to a directory only when it is a real directory owned by their own user and writable by no one else, the agent reads an outcome only from one that no other user controls, and the updater reads from the spool only regular files of bounded size, opened without following links.
- **The OpenWrt updater is a procd service of its own,** `/etc/init.d/headquarter-agent-update`, which the agent restarts after writing its request. A separate service, not a child of the agent's instance, so procd does not stop it with the agent.
- **No progress results.** Adding Downloading or Installing to `Outcome` bumps the protocol version (ADR-008); the agent reports one result after the health gate: Applied, or Failed with the reason (rolled back, tampered, not newer). The hub's No Result timer of 15 minutes covers the 10-minute gate, and a late result still finishes the command.
- **Not built:** the free space check (Not Enough Space). The download is bounded by `ARTIFACT_BYTES` (16 MiB).

## Consequences

### Positive

- A compromised hub can delay or withhold updates but cannot install anything that the release key did not sign, or roll a device back to an older signed release.
- One signed manifest per release protects every format and every installer path, and needs only one small verifier in the agent.
- Devices without internet access update through the hub mirror, with no trust in the mirror.
- Packages stay consistent with dpkg and apk databases, so `apt` and `apk` keep working and show the true version.
- Rollback needs no second boot slot or A/B partition, so it works on routers with 16 MB of flash.
- Provenance, SBOM and reproducible builds let anyone check how a release was built without adding code to the agent.

### Negative

- Two signing keys to protect (minisign for updates, EC P-256 for the apk feed), and apk has no key revocation: a key in `/etc/apk/keys/` is trusted for every package name, not only this one.
- The update path is three installers (`apt`, `apk`, file replace) behind one updater, and the separate root unit adds systemd configuration to test.
- A reboot during an update loses the RAM rollback copy on routers; the new version stays installed.
- Hub-driven updates need the hub; standalone tarball installs without a hub update by hand.
- Before an apt repository exists, Read Only Debian devices update only when a person runs `apt install`.

### Neutral

- Agents do not verify Sigstore attestations; those are for people and audits.
- The update endpoint is part of the device API in #26 and #31, but outside `/agent/v{N}`.
- ZTNET may bundle the released agent package (ADR-006); it installs the same signed `.deb` or `.apk`.

## Risks

- **Freeze attacks are not detected on the device.** TUF-style expiry needs a trusted clock, which routers lack. A hub (or a network attacker in front of a device without the hub mirror) can hide new releases. The hub's own update check, the version column in the portal and Needs Update make this visible to people; devices cannot detect it alone.
- **Release key compromise.** Whoever holds the minisign key can sign an update every device accepts when the owner allows `agent.update`. There is no revocation; recovery is a release signed with a new key, which the attacker can also sign. Keeping the key in a GitHub environment makes a GitHub account compromise a key compromise; offline signing reduces that.
- **apk-tools 3 tooling is young.** #14 builds and signs packages and the index with `apk mkpkg` and `apk mkndx` from a pinned Alpine 3.23 image (apk-tools 3.0.9), not the OpenWrt SDK, and OpenWrt 25.12's apk 3.0.5 installs them and verifies the signatures. A future apk format change could still need the SDK.
- **sysupgrade and `/etc/apk/keys/`.** Third-party feed authors report that the feed's PEM does not survive a sysupgrade unless it is listed in `keep.d` or `/etc/sysupgrade.conf`. The `keep.d` entry above covers it; not tested on a router.
- **Detached updater on procd.** Whether procd kills a child process that has left the agent's session when the agent restarts was not tested. #14 confirms it or uses a second procd instance.
- **Hardened systemd unit versus collectors.** Some collectors (#28) may need capabilities or paths that the unit blocks; each exception must be justified in #13.
- **Not measured:** overlay space during `apk add` on JFFS2 or UBIFS, the size cargo-auditable adds on MIPS, reproducibility of the `.deb` and `.apk` archives.

## Alternatives Considered

| Alternative | Why rejected |
| --- | --- |
| Package feeds only (apt repository and apk feed), hub only says "update now" | Two native trust roots and no agent-side check; the hub mirror would need TLS that apt and apk trust; rollback depends on each feed keeping old versions; a malicious hub could still ask for a downgrade to an old signed version |
| Self-replacing binary for every platform, packages only for first install | Leaves dpkg and apk databases out of date, `apk upgrade` or `apt` would later overwrite it, and file checks report modified files |
| TUF (for example the `tough` crate) in the agent | Strongest model, but timestamp and snapshot roles depend on clocks routers lack, and the client is far larger than the agent's whole TLS stack |
| Sigstore (cosign, keyless) verified by the agent | Needs X.509, a transparency log, valid time and internet access; used for people instead |
| OpenPGP signatures (gpg, Sequoia, rPGP) in the agent | Larger parsers and a format with many options for one Ed25519 check; minisign is one key and one signature |
| A/B binary slots on flash | Doubles the agent's flash use on 16 MB routers; RAM and the feed hold the rollback copy instead |
| Signing key on the hub | Makes a hub compromise a fleet compromise; forbidden by ADR-009 |
| Signed apt repository in the first release | A third key and a second static tree for convenience only; deferred until people ask for unattended upgrades |
| `.rpm` in the first release | The tarball covers non-Debian distributions; cargo-generate-rpm can add it later |
| Support OpenWrt 24.10 with opkg and usign | A second package format and key type for a release the issue scope leaves out |
| Distribute through the official OpenWrt packages feed | Would reuse OpenWrt's signing, but releases would follow OpenWrt's review and schedule; worth proposing after 1.0.0 |

## References

- Issue #23 and the issues it blocks: #13, #14, #29, #31
- [ADR-006](./006-shared-device-component-with-ztnet.md), [ADR-007](./007-agent-language-and-footprint.md), [ADR-008](./008-agent-transport-and-wire-protocol.md), [ADR-009](./009-device-enrollment-identity-and-trust.md), [ADR-010](./010-consent-and-permission-model.md)
- [minisign-verify](https://docs.rs/minisign-verify), zero-dependency minisign verification
- [apk mkpkg(8)](https://man.archlinux.org/man/apk-mkpkg.8.en), apk-tools 3 package creation
- [owfeed](https://github.com/owfeed/owfeed) and [mineextremely/openwrt-feed](https://github.com/mineextremely/openwrt-feed), third-party OpenWrt apk feeds: EC P-256 keys, per-architecture indexes, sysupgrade and trust scope notes (secondary sources)
- [OpenWrt sysupgrade](https://openwrt.org/docs/guide-user/installation/generic.sysupgrade) and [preserving packages](https://openwrt.org/docs/guide-user/installation/sysupgrade.packages)
- [Debian: using third-party repositories](https://wiki.debian.org/DebianRepository/UseThirdParty), `Signed-By` and keyring locations
- [The Update Framework security model](https://theupdateframework.io/security/), rollback, freeze and mix-and-match attacks
- [GitHub artifact attestations](https://docs.github.com/actions/security-guides/using-artifact-attestations-to-establish-provenance-for-builds)
- [cargo-auditable](https://docs.rs/crate/cargo-auditable/0.7.3/source/README.md) and [cargo-cyclonedx](https://github.com/CycloneDX/cyclonedx-rust-cargo)
