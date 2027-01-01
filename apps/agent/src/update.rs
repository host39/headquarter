//! Agent updates ([ADR-012], "Update Path"): the `agent.update` capability.
//!
//! The agent never installs anything itself. It fetches the release manifest and its signature
//! from the hub's update endpoint, checks them with the release keys built into it, downloads the
//! artifact for its own installation (and, for packages, its own release as the rollback copy),
//! checks every byte against the manifest, and leaves a request in its spool directory. The
//! updater, `headquarter-agent update-apply`, runs as root in a unit of its own (a systemd unit
//! started by a `.path` unit on Linux, a procd service on OpenWrt, a service on Windows, a daemon
//! launchd starts on macOS), so it survives the agent's restart. It trusts nothing in the spool: it checks the signature, the version and every hash
//! again, copies what it installs into its own directory first, installs, waits for the new agent
//! to come back, and rolls back when it does not. Its outcome becomes the command's result.
//!
//! [ADR-012]: https://github.com/host39/headquarter/blob/main/docs/adr/012-agent-packaging-signing-and-updates.md

#[cfg(target_os = "linux")]
mod systemd;

use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};

use aws_lc_rs::digest::{SHA256, digest};
use flate2::read::GzDecoder;
use headquarter_protocol::limits::ARTIFACT_BYTES;
use headquarter_protocol::release::{MANIFEST, SIGNATURE};
use headquarter_protocol::{Artifact, Keys, Manifest, Outcome, Package, Platform, newer};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::VERSION;
use crate::config::Config;
use crate::private::{self, bounded};
#[cfg(unix)]
use crate::process;
use crate::system::end_of;
use crate::system::platform;

/// Largest request or health marker the updater reads from the spool.
const SMALL_BYTES: usize = 64 * 1024;

/// How long the updater waits for the new agent's first successful poll.
pub const HEALTH: Duration = Duration::from_secs(10 * 60);

/// How long an installer (`dpkg`, `apk`, `installer`, `systemctl`) may run.
#[cfg(unix)]
const INSTALL_TIMEOUT: Duration = Duration::from_secs(5 * 60);

/// In the spool: the request the agent leaves for the updater.
const REQUEST: &str = "request.json";
/// In the spool: the version of the agent that last polled the hub successfully.
const HEALTHY: &str = "healthy";
/// In the spool: the command whose outcome the agent already reported.
const REPORTED: &str = "reported";
/// In the updater's directory: the outcome of the last update.
const OUTCOME: &str = "outcome.json";
/// In the updater's directory: the copy of the running agent kept for a rollback.
const PREVIOUS: &str = "previous";
/// In the updater's directory: the binary taken out of a tarball.
const BINARY: &str = "binary";

/// The two directories of an update.
#[derive(Clone, Debug)]
pub struct Paths {
    /// Written by the agent: downloads, the request and the health marker.
    pub spool: PathBuf,
    /// Written by the updater: its own copies and the outcome. Readable by the agent.
    pub work: PathBuf,
}

/// How this agent was installed, which decides the artifact and the installer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Install {
    /// The `.deb` for a Debian architecture, installed with `dpkg`.
    Deb { arch: String },
    /// The `.apk` for an OpenWrt package architecture, installed with `apk`.
    Apk { arch: String },
    /// The binary from a tarball, which replaces the file at `binary`.
    File { binary: PathBuf },
    /// The `.pkg` for a Mac's architecture, installed with `installer`.
    Pkg { arch: String },
    /// The Windows program for `arch`, which replaces the file at `binary`.
    Exe { arch: String, binary: PathBuf },
}

impl Install {
    /// Reads how the agent under `root` was installed: apk on OpenWrt, dpkg when the package
    /// database lists it, otherwise the file this process runs from.
    pub fn detect(platform: Platform, root: &Path) -> Result<Self, String> {
        match platform {
            // The app installs its own update through `PackageInstaller` (ADR-013).
            Platform::Android => Err("Android updates go through the app".to_owned()),
            Platform::OpenWrt => {
                let arch = crate::system::read_line(&root.join("etc/apk/arch"))
                    .ok_or("the OpenWrt package architecture is unknown")?;
                Ok(Self::Apk { arch })
            }
            Platform::Linux => {
                if root
                    .join("var/lib/dpkg/info/headquarter-agent.list")
                    .exists()
                {
                    let arch = deb_arch().ok_or("this CPU has no Debian package")?;
                    Ok(Self::Deb {
                        arch: arch.to_owned(),
                    })
                } else {
                    Ok(Self::File { binary: own()? })
                }
            }
            Platform::Windows => {
                let arch = windows_arch().ok_or("this CPU has no Windows release")?;
                Ok(Self::Exe {
                    arch: arch.to_owned(),
                    binary: own()?,
                })
            }
            Platform::MacOs => {
                let arch = mac_arch().ok_or("this CPU has no macOS release")?;
                Ok(Self::Pkg {
                    arch: arch.to_owned(),
                })
            }
        }
    }

    /// The artifact kind and the architecture it is chosen by.
    fn package(&self) -> (Package, &str) {
        match self {
            Self::Deb { arch } => (Package::Deb, arch),
            Self::Apk { arch } => (Package::Apk, arch),
            Self::Pkg { arch } => (Package::Pkg, arch),
            Self::File { .. } => (Package::Tarball, ISA),
            Self::Exe { arch, .. } => (Package::Exe, arch),
        }
    }

    /// The artifact of `manifest` for this installation.
    fn artifact<'a>(&self, manifest: &'a Manifest) -> Result<&'a Artifact, String> {
        let (kind, arch) = self.package();
        let kind_name = match kind {
            Package::Tarball => "tarball",
            Package::Deb => ".deb",
            Package::Apk => ".apk",
            Package::Android => "Android app",
            Package::Exe => ".exe",
            Package::Pkg => ".pkg",
        };
        manifest
            .artifact(kind, arch)
            .ok_or_else(|| format!("release {} has no {kind_name} for {arch}", manifest.version))
    }
}

/// The file this process runs from.
fn own() -> Result<PathBuf, String> {
    std::env::current_exe().map_err(|error| format!("the agent's own file is unknown: {error}"))
}

/// The ISA of this build, as release file names spell it.
pub const ISA: &str = if cfg!(target_arch = "x86_64") {
    "x86_64"
} else if cfg!(target_arch = "aarch64") {
    "aarch64"
} else if cfg!(target_arch = "arm") {
    "armv7"
} else if cfg!(all(target_arch = "mips", target_endian = "little")) {
    "mipsel"
} else if cfg!(target_arch = "mips") {
    "mips"
} else {
    "unknown"
};

/// The Debian architecture of this build.
fn deb_arch() -> Option<&'static str> {
    match ISA {
        "x86_64" => Some("amd64"),
        "aarch64" => Some("arm64"),
        "armv7" => Some("armhf"),
        _ => None,
    }
}

/// This build's architecture as macOS spells it.
fn mac_arch() -> Option<&'static str> {
    match ISA {
        "x86_64" => Some("x86_64"),
        "aarch64" => Some("arm64"),
        _ => None,
    }
}

/// This build's architecture as Windows downloads spell it.
fn windows_arch() -> Option<&'static str> {
    match ISA {
        "x86_64" => Some("x64"),
        "aarch64" => Some("arm64"),
        _ => None,
    }
}

/// One signed release as the agent fetched it: the manifest, its signature and the artifact.
#[derive(Clone, Debug, Serialize, Deserialize)]
struct Bundle {
    manifest: String,
    signature: String,
    file: String,
}

/// What the agent asks the updater to install.
#[derive(Clone, Debug, Serialize, Deserialize)]
struct Request {
    command: Uuid,
    target: Bundle,
    /// The running agent's own release, for a rollback through the package manager.
    current: Option<Bundle>,
}

/// The updater's outcome of one update command.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Done {
    pub command: Uuid,
    pub outcome: Outcome,
}

/// Downloads one file of a release from the hub: (version, file name) to bytes or the reason.
pub type Fetch<'a> = dyn FnMut(&str, &str) -> Result<Vec<u8>, String> + 'a;

/// Agent side: fetches and checks release `version` through `fetch` and leaves the request for
/// the updater. An error is the reason the command failed.
pub fn prepare(
    fetch: &mut Fetch<'_>,
    keys: &Keys,
    install: &Install,
    paths: &Paths,
    command: Uuid,
    version: &str,
) -> Result<(), String> {
    if pending(paths) {
        return Err("another update is running".to_owned());
    }
    if !newer(version, VERSION) {
        return Err(format!("release {version} is not newer than {VERSION}"));
    }
    private::own_directory(&paths.spool, 0o700)
        .map_err(|error| format!("the spool is not writable: {error}"))?;
    clear(&paths.spool, &[HEALTHY, REPORTED]);
    let mut bundle = |version: &str| -> Result<Bundle, String> {
        let manifest = fetch(version, MANIFEST)?;
        let signature = String::from_utf8(fetch(version, SIGNATURE)?)
            .map_err(|_| "the release signature is not text".to_owned())?;
        let verified = keys
            .verify(&manifest, &signature)
            .map_err(|error| error.to_string())?;
        if verified.version != version {
            return Err(format!("the manifest names {}", verified.version));
        }
        let artifact = install.artifact(&verified)?;
        let bytes = fetch(version, &artifact.file)?;
        check(artifact, &bytes)?;
        write(&paths.spool.join(&artifact.file), &bytes, 0o600)
            .map_err(|error| format!("the download was not saved: {error}"))?;
        Ok(Bundle {
            manifest: String::from_utf8(manifest).map_err(|_| "the manifest is not text")?,
            signature,
            file: artifact.file.clone(),
        })
    };
    let target = bundle(version)?;
    let current = match install {
        Install::File { .. } | Install::Exe { .. } => None,
        Install::Deb { .. } | Install::Apk { .. } | Install::Pkg { .. } => {
            Some(bundle(VERSION).map_err(|error| {
                format!("no copy of the running release {VERSION} to roll back to: {error}")
            })?)
        }
    };
    let request = Request {
        command,
        target,
        current,
    };
    let bytes = serde_json::to_vec(&request).map_err(|error| error.to_string())?;
    write(&paths.spool.join(REQUEST), &bytes, 0o600)
        .map_err(|error| format!("the update request was not saved: {error}"))
}

/// Agent side: records that this agent polled the hub successfully, so the updater knows the new
/// version came back.
pub fn healthy(paths: &Paths) -> io::Result<()> {
    // Older updaters still waiting during the transition need the marker as well.
    #[cfg(target_os = "linux")]
    if platform() == Platform::Linux {
        systemd::notify()?;
    }
    private::own_directory(&paths.spool, 0o700)?;
    write(&paths.spool.join(HEALTHY), VERSION.as_bytes(), 0o644)
}

/// Agent side: the updater's outcome the agent has not reported yet. Call [`reported`] once the
/// hub has it.
pub fn outcome(paths: &Paths) -> Option<Done> {
    // The updater makes this folder as root. Before its first update another local user could
    // have put something else at its name.
    match private::is_trusted(&paths.work) {
        Ok(true) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => return None,
        Ok(false) | Err(_) => {
            tracing::warn!(directory = %paths.work.display(), "agent.update.outcome-untrusted");
            return None;
        }
    }
    let bytes = bounded(&paths.work.join(OUTCOME), SMALL_BYTES).ok()?;
    let done: Done = serde_json::from_slice(&bytes).ok()?;
    let reported = fs::read_to_string(paths.spool.join(REPORTED)).unwrap_or_default();
    (reported.trim() != done.command.to_string()).then_some(done)
}

/// Agent side: remembers that the hub has the outcome of `command`, and drops the downloads.
pub fn reported(paths: &Paths, command: Uuid) -> io::Result<()> {
    private::own_directory(&paths.spool, 0o700)?;
    clear(&paths.spool, &[HEALTHY]);
    write(
        &paths.spool.join(REPORTED),
        command.to_string().as_bytes(),
        0o600,
    )
}

/// Agent side: whether a request waits for the updater.
pub fn pending(paths: &Paths) -> bool {
    paths.spool.join(REQUEST).exists()
}

/// The updater of this installation: carries out the request in the spool, if there is one.
pub fn apply(config: &Config) -> Result<Option<Done>, String> {
    let mut updater = Updater {
        paths: config.updates(),
        keys: Keys::builtin(),
        install: Install::detect(platform(), Path::new("/"))?,
        installer: &mut System,
        health: HEALTH,
    };
    updater.run().map_err(|error| error.to_string())
}

/// Evidence of the first successful poll after this installation.
pub enum HealthCheck {
    /// OpenWrt, macOS and Windows keep their platform's version marker.
    Marker,
    /// The Linux system manager owns the service status.
    #[cfg(target_os = "linux")]
    Service(Box<dyn Fn(&str) -> bool>),
}

impl HealthCheck {
    fn confirmed(&self, spool: &Spool, version: &str) -> bool {
        match self {
            Self::Marker => spool
                .read(HEALTHY, SMALL_BYTES)
                .is_ok_and(|bytes| String::from_utf8_lossy(&bytes).trim() == version),
            #[cfg(target_os = "linux")]
            Self::Service(check) => check(version),
        }
    }
}

/// Installs a file the updater checked, and restarts the agent.
pub trait Installer {
    /// Selects the health check before installation so a failed preflight changes nothing.
    fn health_check(&self, _install: &Install) -> Result<HealthCheck, String> {
        #[cfg(target_os = "linux")]
        {
            systemd::watch(_install, systemd::show, |pid| {
                PathBuf::from(format!("/proc/{pid}/exe"))
            })
        }
        #[cfg(not(target_os = "linux"))]
        Ok(HealthCheck::Marker)
    }

    /// `file` is a `.deb`, an `.apk`, a `.pkg`, or a bare binary for [`Install::File`] and [`Install::Exe`].
    fn install(&mut self, install: &Install, file: &Path) -> Result<(), String>;
}

/// The real installers. The packages' own scripts restart the agent; a replaced file is
/// followed by a restart through systemd, or between a stop and a start of the Windows service.
pub struct System;

#[cfg(windows)]
impl Installer for System {
    fn install(&mut self, install: &Install, file: &Path) -> Result<(), String> {
        let Install::Exe { binary, .. } = install else {
            return Err("this is not a Windows release".to_owned());
        };
        crate::windows::replace(file, binary)
    }
}

#[cfg(unix)]
impl Installer for System {
    fn install(&mut self, install: &Install, file: &Path) -> Result<(), String> {
        let path = file.to_str().ok_or("the file path is not text")?;
        match install {
            Install::Deb { .. } => process::run("dpkg", &["-i", path], INSTALL_TIMEOUT)?,
            // The package's signature is checked against /etc/apk/keys as well.
            Install::Apk { .. } => {
                process::run("apk", &["add", "--no-network", path], INSTALL_TIMEOUT)?;
                // Installing a file pins the world to exactly this package, so `apk upgrade`
                // would pass over later releases. Adding the name replaces the pin. The release
                // is installed either way, so a failure here does not roll it back.
                let name = ["add", "--no-network", "headquarter-agent"];
                process::run("apk", &name, INSTALL_TIMEOUT).unwrap_or_else(|error| {
                    tracing::warn!(error, "agent.update.apk_pinned");
                    String::new()
                })
            }
            // The package's own scripts restart the agent and leave the updater running.
            Install::Pkg { .. } => process::run(
                "/usr/sbin/installer",
                &["-pkg", path, "-target", "/"],
                INSTALL_TIMEOUT,
            )?,
            Install::File { binary } => {
                replace(file, binary)
                    .map_err(|error| format!("the binary was not replaced: {error}"))?;
                process::run(
                    "systemctl",
                    &["try-restart", "headquarter-agent.service"],
                    INSTALL_TIMEOUT,
                )?
            }
            Install::Exe { .. } => return Err("this is a Windows release".to_owned()),
        };
        Ok(())
    }
}

/// The updater: `headquarter-agent update-apply`, run as root.
pub struct Updater<'a> {
    pub paths: Paths,
    pub keys: Keys,
    pub install: Install,
    pub installer: &'a mut dyn Installer,
    /// How long the new agent gets to poll the hub; [`HEALTH`] outside tests.
    pub health: Duration,
}

/// The spool is writable by the unprivileged agent. On Unix retain its directory descriptor
/// so every read and removal stays relative to the directory the updater actually opened.
struct Spool {
    #[cfg(unix)]
    directory: std::os::fd::OwnedFd,
    #[cfg(not(unix))]
    path: PathBuf,
}

impl Spool {
    fn open(path: &Path) -> io::Result<Self> {
        #[cfg(unix)]
        {
            use rustix::fs::{Mode, OFlags, open};

            let directory = open(
                path,
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            )?;
            Ok(Self { directory })
        }
        #[cfg(not(unix))]
        {
            if !fs::symlink_metadata(path)?.is_dir() {
                return Err(io::Error::other("the spool is not a directory"));
            }
            Ok(Self {
                path: path.to_owned(),
            })
        }
    }

    fn read(&self, name: &str, limit: usize) -> io::Result<Vec<u8>> {
        if Path::new(name).file_name() != Some(std::ffi::OsStr::new(name)) {
            return Err(io::Error::other("not a spool file name"));
        }
        #[cfg(unix)]
        {
            use rustix::fs::{Mode, OFlags, openat};

            let file = fs::File::from(openat(
                &self.directory,
                name,
                OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
                Mode::empty(),
            )?);
            if !file.metadata()?.is_file() {
                return Err(io::Error::other("not a regular spool file"));
            }
            private::read_bounded(file, limit)
        }
        #[cfg(not(unix))]
        bounded(&self.path.join(name), limit)
    }

    fn remove(&self, name: &'static str) -> io::Result<()> {
        debug_assert!(matches!(name, REQUEST | HEALTHY));
        #[cfg(unix)]
        let removed = rustix::fs::unlinkat(&self.directory, name, rustix::fs::AtFlags::empty())
            .map_err(io::Error::from);
        #[cfg(not(unix))]
        let removed = fs::remove_file(self.path.join(name));
        match removed {
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
            result => result,
        }
    }
}

impl Updater<'_> {
    /// Carries out the request in the spool, if there is one, and records the outcome for the
    /// agent. Returns the outcome.
    pub fn run(&mut self) -> io::Result<Option<Done>> {
        let spool = match Spool::open(&self.paths.spool) {
            Ok(spool) => spool,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error),
        };
        let request = match spool.read(REQUEST, SMALL_BYTES) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error),
        };
        private::own_directory(&self.paths.work, 0o755)?;
        clear(&self.paths.work, &[]);
        let done = match serde_json::from_slice::<Request>(&request) {
            Ok(request) => Done {
                command: request.command,
                outcome: match self.update(&spool, &request) {
                    Ok(()) => Outcome::Applied,
                    Err(reason) => Outcome::Failed { reason },
                },
            },
            Err(error) => {
                tracing::warn!(error = %error, "agent.update.request-invalid");
                spool.remove(REQUEST)?;
                return Ok(None);
            }
        };
        tracing::info!(command = %done.command, outcome = ?done.outcome, "agent.update.finished");
        clear(&self.paths.work, &[]);
        let bytes = serde_json::to_vec(&done).map_err(io::Error::other)?;
        write(&self.paths.work.join(OUTCOME), &bytes, 0o644)?;
        // Removed last: while it exists the agent starts no other update, and once it is gone
        // the `.path` unit does not start the updater again.
        spool.remove(REQUEST)?;
        Ok(Some(done))
    }

    fn update(&mut self, spool: &Spool, request: &Request) -> Result<(), String> {
        let signed = self
            .keys
            .verify(
                request.target.manifest.as_bytes(),
                &request.target.signature,
            )
            .map_err(|error| error.to_string())?;
        if !newer(&signed.version, VERSION) {
            return Err(format!(
                "release {} is not newer than {VERSION}",
                signed.version
            ));
        }
        let (target, version) = self.take(spool, &request.target)?;
        let previous = match &self.install {
            Install::File { binary } | Install::Exe { binary, .. } => {
                let copy = self.paths.work.join(PREVIOUS);
                fs::copy(binary, &copy)
                    .map_err(|error| format!("the running agent was not copied: {error}"))?;
                copy
            }
            Install::Deb { .. } | Install::Apk { .. } | Install::Pkg { .. } => {
                let bundle = request
                    .current
                    .as_ref()
                    .ok_or("no copy of the running release to roll back to")?;
                let (copy, current) = self.take(spool, bundle)?;
                if current != VERSION {
                    return Err(format!("the rollback copy is {current}, not {VERSION}"));
                }
                copy
            }
        };
        let check = self.installer.health_check(&self.install)?;
        // The marker of an earlier run must not count for this one.
        spool
            .remove(HEALTHY)
            .map_err(|error| format!("the previous health marker could not be removed: {error}"))?;
        tracing::info!(version, "agent.update.installing");
        if let Err(reason) = self.installer.install(&self.install, &target) {
            let reason = end_of(&reason, INSTALLER_BYTES);
            let back = self.rollback(&previous);
            return Err(format!("installing {version} failed: {reason}; {back}"));
        }
        let deadline = Instant::now() + self.health;
        while Instant::now() < deadline {
            if check.confirmed(spool, &version) && Instant::now() < deadline {
                return Ok(());
            }
            thread::sleep(
                Duration::from_secs(1).min(deadline.saturating_duration_since(Instant::now())),
            );
        }
        let back = self.rollback(&previous);
        Err(format!(
            "{version} did not reach the hub within {} s; {back}",
            self.health.as_secs()
        ))
    }

    /// Reinstalls the previous agent and says how that went.
    fn rollback(&mut self, previous: &Path) -> String {
        match self.installer.install(&self.install, previous) {
            Ok(()) => format!("rolled back to {VERSION}"),
            Err(reason) => format!(
                "the rollback to {VERSION} failed: {}",
                end_of(&reason, INSTALLER_BYTES)
            ),
        }
    }

    /// Checks a bundle from the spool again and copies its artifact into the updater's own
    /// directory, so nothing the agent can change afterwards is installed. Returns the copy
    /// (the bare binary for a tarball) and the release version.
    fn take(&self, spool: &Spool, bundle: &Bundle) -> Result<(PathBuf, String), String> {
        let manifest = self
            .keys
            .verify(bundle.manifest.as_bytes(), &bundle.signature)
            .map_err(|error| error.to_string())?;
        let artifact = self.install.artifact(&manifest)?;
        if artifact.file != bundle.file {
            return Err(format!(
                "{} is not the artifact for this device",
                bundle.file
            ));
        }
        let bytes = spool
            .read(&artifact.file, ARTIFACT_BYTES)
            .map_err(|error| format!("{} is unreadable: {error}", artifact.file))?;
        check(artifact, &bytes)?;
        let (bytes, name) = match artifact.kind {
            Package::Tarball => (binary(&bytes)?, BINARY),
            Package::Deb | Package::Apk | Package::Android | Package::Exe | Package::Pkg => {
                (bytes, artifact.file.as_str())
            }
        };
        let copy = self.paths.work.join(format!("{}-{name}", manifest.version));
        write(&copy, &bytes, 0o600).map_err(|error| format!("the copy failed: {error}"))?;
        Ok((copy, manifest.version))
    }
}

/// Bytes of an installer's words kept in a reason: two of them and the rest fit a result.
const INSTALLER_BYTES: usize = 80;

/// Checks bytes against their manifest entry.
fn check(artifact: &Artifact, bytes: &[u8]) -> Result<(), String> {
    if bytes.len() as u64 != artifact.size {
        return Err(format!("{} has the wrong size", artifact.file));
    }
    let sha256: String = digest(&SHA256, bytes)
        .as_ref()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    if sha256 != artifact.sha256 {
        return Err(format!(
            "{} does not match the signed manifest",
            artifact.file
        ));
    }
    Ok(())
}

/// The agent binary inside a release tarball (`headquarter-agent-<version>-<isa>/headquarter-agent`).
fn binary(tarball: &[u8]) -> Result<Vec<u8>, String> {
    let mut tar = Vec::new();
    GzDecoder::new(tarball)
        .take(4 * ARTIFACT_BYTES as u64)
        .read_to_end(&mut tar)
        .map_err(|error| format!("the tarball does not unpack: {error}"))?;
    let mut at = 0;
    while at + 512 <= tar.len() {
        let header = &tar[at..at + 512];
        if header.iter().all(|byte| *byte == 0) {
            break;
        }
        let text = |range: std::ops::Range<usize>| {
            let field = &header[range];
            let end = field
                .iter()
                .position(|byte| *byte == 0)
                .unwrap_or(field.len());
            String::from_utf8_lossy(&field[..end]).trim().to_owned()
        };
        let size = usize::from_str_radix(&text(124..136), 8)
            .map_err(|_| "the tarball has a bad header".to_owned())?;
        let start = at + 512;
        let end = start
            .checked_add(size)
            .filter(|end| *end <= tar.len())
            .ok_or("the tarball is cut short")?;
        let name = text(0..100);
        let regular = matches!(header[156], b'0' | 0);
        if regular && name.split('/').nth(1) == Some("headquarter-agent") {
            return Ok(tar[start..end].to_vec());
        }
        at = start + size.div_ceil(512) * 512;
    }
    Err("the tarball holds no agent binary".to_owned())
}

/// Replaces `binary` atomically with the file at `source`: a copy beside it, synced, renamed.
#[cfg(unix)]
fn replace(source: &Path, binary: &Path) -> io::Result<()> {
    let bytes = fs::read(source)?;
    let name = binary
        .file_name()
        .ok_or_else(|| io::Error::other("no file name"))?;
    let beside = binary.with_file_name(format!(".{}.new", name.to_string_lossy()));
    remove(&beside);
    write(&beside, &bytes, 0o755)?;
    fs::rename(&beside, binary)
}

/// Writes a new file: an existing file or link at `path` is removed first and never followed.
fn write(path: &Path, bytes: &[u8], mode: u32) -> io::Result<()> {
    remove(path);
    let mut file = private::create_file(OpenOptions::new().create_new(true), path, mode)?;
    file.write_all(bytes)?;
    file.sync_all()
}

fn remove(path: &Path) {
    let _ = fs::remove_file(path);
}

/// Removes the files of `directory` except `keep`.
fn clear(directory: &Path, keep: &[&str]) {
    for entry in crate::system::entries(directory) {
        let name = entry
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("");
        if !keep.contains(&name) {
            remove(&entry);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::io::Cursor;

    use flate2::Compression;
    use flate2::write::GzEncoder;
    use minisign::{KeyAlgorithm, KeyPair};
    use serde_json::json;

    use super::*;

    #[test]
    fn updater_spool_reads_file_names_relative_to_the_open_directory() {
        let fixture = setup();
        fs::create_dir(&fixture.paths.spool).expect("spool directory");
        fs::write(fixture.paths.spool.join(REQUEST), b"fixture request").expect("write fixture");
        let spool = Spool::open(&fixture.paths.spool).expect("open spool");
        #[cfg(unix)]
        fs::rename(&fixture.paths.spool, fixture.directory.join("held-spool"))
            .expect("move the fixture directory");
        assert_eq!(
            spool.read(REQUEST, SMALL_BYTES).expect("read"),
            b"fixture request"
        );
        let invalid = spool
            .read("nested/request.json", SMALL_BYTES)
            .expect_err("only file names are accepted");
        assert_eq!(invalid.to_string(), "not a spool file name");
        spool.remove(REQUEST).expect("remove the fixture");
        spool.remove(REQUEST).expect("already removed");
        assert_eq!(
            spool
                .read(REQUEST, SMALL_BYTES)
                .expect_err("removed")
                .kind(),
            io::ErrorKind::NotFound
        );
    }

    /// A signing key and the releases it signed, as the hub would serve them.
    struct Releases {
        pair: KeyPair,
        files: BTreeMap<(String, String), Vec<u8>>,
    }

    impl Releases {
        fn new() -> Self {
            Self {
                pair: KeyPair::generate_unencrypted_keypair(KeyAlgorithm::Ed25519).expect("pair"),
                files: BTreeMap::new(),
            }
        }

        fn keys(&self) -> Keys {
            Keys::parse(&self.pair.pk.to_box().expect("box").into_string()).expect("keys")
        }

        /// Publishes `version` with a tarball for this ISA holding `binary` and an amd64 .deb.
        fn publish(&mut self, version: &str, binary: &[u8]) {
            let tarball = tarball(&format!("headquarter-agent-{version}-{ISA}"), binary);
            let deb = format!("deb of {version}").into_bytes();
            let entry = |file: &str, kind: &str, arch: Option<&str>, bytes: &[u8]| {
                let sha256: String = digest(&SHA256, bytes)
                    .as_ref()
                    .iter()
                    .map(|byte| format!("{byte:02x}"))
                    .collect();
                json!({"file": file, "kind": kind, "isa": ISA, "arch": arch,
                       "target": "t", "sha256": sha256, "size": bytes.len()})
            };
            let tar_name = format!("headquarter-agent-{version}-{ISA}.tar.gz");
            let deb_name = format!("headquarter-agent_{version}_amd64.deb");
            let manifest = serde_json::to_vec(&json!({
                "name": "headquarter-agent",
                "version": version,
                "artifacts": [
                    entry(&tar_name, "tarball", None, &tarball),
                    entry(&deb_name, "deb", Some("amd64"), &deb),
                ]
            }))
            .expect("json");
            let signature =
                minisign::sign(None, &self.pair.sk, Cursor::new(&manifest), Some("t"), None)
                    .expect("sign")
                    .into_string();
            for (file, bytes) in [
                (MANIFEST.to_owned(), manifest),
                (SIGNATURE.to_owned(), signature.into_bytes()),
                (tar_name, tarball),
                (deb_name, deb),
            ] {
                self.files.insert((version.to_owned(), file), bytes);
            }
        }

        fn fetch(&self) -> impl FnMut(&str, &str) -> Result<Vec<u8>, String> + '_ {
            |version: &str, file: &str| {
                self.files
                    .get(&(version.to_owned(), file.to_owned()))
                    .cloned()
                    .ok_or_else(|| format!("{file} of {version} is not on the hub"))
            }
        }
    }

    /// A one-file release tarball: `<directory>/headquarter-agent`, as agent-release.sh packs it.
    fn tarball(directory: &str, binary: &[u8]) -> Vec<u8> {
        let mut header = [0u8; 512];
        let name = format!("{directory}/headquarter-agent");
        header[..name.len()].copy_from_slice(name.as_bytes());
        let size = format!("{:011o}\0", binary.len());
        header[124..136].copy_from_slice(size.as_bytes());
        header[156] = b'0';
        let mut tar = header.to_vec();
        tar.extend_from_slice(binary);
        tar.resize(tar.len().div_ceil(512) * 512 + 1024, 0);
        let mut gzip = GzEncoder::new(Vec::new(), Compression::default());
        gzip.write_all(&tar).expect("gzip");
        gzip.finish().expect("gzip")
    }

    /// Records installs; `comes_back` writes the health marker of the version it installs, as a
    /// new agent does after its first poll.
    struct Fake {
        installed: Vec<Vec<u8>>,
        comes_back: Option<(PathBuf, String)>,
        fail: bool,
    }

    impl Installer for Fake {
        fn health_check(&self, _install: &Install) -> Result<HealthCheck, String> {
            Ok(HealthCheck::Marker)
        }

        fn install(&mut self, _install: &Install, file: &Path) -> Result<(), String> {
            self.installed.push(fs::read(file).expect("installed file"));
            if self.fail {
                self.fail = false;
                return Err("dpkg returned exit code 1".to_owned());
            }
            if let Some((spool, version)) = self.comes_back.take() {
                fs::write(spool.join(HEALTHY), version).expect("marker");
            }
            Ok(())
        }
    }

    struct Setup {
        directory: PathBuf,
        paths: Paths,
        binary: PathBuf,
        releases: Releases,
    }

    impl Drop for Setup {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.directory);
        }
    }

    fn setup() -> Setup {
        let directory = std::env::temp_dir().join(format!("hq-agent-update-{}", Uuid::now_v7()));
        fs::create_dir_all(&directory).expect("directory");
        let binary = directory.join("headquarter-agent");
        fs::write(&binary, b"running agent").expect("binary");
        let mut releases = Releases::new();
        releases.publish("0.1.0", b"new agent");
        releases.publish(VERSION, b"running agent");
        Setup {
            paths: Paths {
                spool: directory.join("spool"),
                work: directory.join("work"),
            },
            binary,
            directory,
            releases,
        }
    }

    impl Setup {
        fn file(&self) -> Install {
            Install::File {
                binary: self.binary.clone(),
            }
        }

        fn prepare(&self, install: &Install, version: &str) -> Result<(), String> {
            let mut fetch = self.releases.fetch();
            prepare(
                &mut fetch,
                &self.releases.keys(),
                install,
                &self.paths,
                Uuid::from_u128(7),
                version,
            )
        }

        fn apply(&self, install: Install, installer: &mut dyn Installer) -> Option<Done> {
            Updater {
                paths: self.paths.clone(),
                keys: self.releases.keys(),
                install,
                installer,
                health: Duration::from_millis(200),
            }
            .run()
            .expect("run")
        }

        fn fake(&self, comes_back: Option<&str>) -> Fake {
            Fake {
                installed: Vec::new(),
                comes_back: comes_back
                    .map(|version| (self.paths.spool.clone(), version.to_owned())),
                fail: false,
            }
        }
    }

    fn failed(done: Option<Done>) -> String {
        match done.map(|done| done.outcome) {
            Some(Outcome::Failed { reason }) => reason,
            other => panic!("expected a failure, got {other:?}"),
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn systemd_requires_main_notifications_before_install_and_ignores_the_marker() {
        struct Managed {
            fake: Fake,
            access: &'static str,
        }

        impl Installer for Managed {
            fn health_check(&self, install: &Install) -> Result<HealthCheck, String> {
                let access = self.access;
                systemd::watch(
                    install,
                    move || {
                        Ok(format!(
                            "ActiveState=active\nSubState=running\nMainPID=41\n\
                             InvocationID=11111111111111111111111111111111\n\
                             NotifyAccess={access}\nStatusText=\n"
                        ))
                    },
                    |_| unreachable!(),
                )
            }

            fn install(&mut self, install: &Install, file: &Path) -> Result<(), String> {
                self.fake.install(install, file)
            }
        }

        let setup = setup();
        let mut managed = Managed {
            fake: setup.fake(Some("0.1.0")),
            access: "none",
        };
        setup.prepare(&setup.file(), "0.1.0").expect("prepared");
        let reason = failed(setup.apply(setup.file(), &mut managed));
        assert!(reason.contains("NotifyAccess=main"), "{reason}");
        assert!(managed.fake.installed.is_empty());

        managed.access = "main";
        setup.prepare(&setup.file(), "0.1.0").expect("prepared");
        let reason = failed(setup.apply(setup.file(), &mut managed));
        assert!(reason.contains("rolled back"), "{reason}");
        assert_eq!(
            managed.fake.installed,
            [b"new agent".to_vec(), b"running agent".to_vec()]
        );
    }

    #[test]
    fn installs_a_signed_release_once_the_new_agent_comes_back() {
        let setup = setup();
        setup.prepare(&setup.file(), "0.1.0").expect("prepared");
        assert!(
            setup
                .prepare(&setup.file(), "0.1.0")
                .expect_err("one at a time")
                .contains("another update")
        );
        let mut fake = setup.fake(Some("0.1.0"));
        let done = setup.apply(setup.file(), &mut fake).expect("an outcome");
        assert_eq!(done.command, Uuid::from_u128(7));
        assert_eq!(done.outcome, Outcome::Applied);
        // The bare binary out of the tarball, not the tarball.
        assert_eq!(fake.installed, vec![b"new agent".to_vec()]);
        assert!(!setup.paths.spool.join(REQUEST).exists());
        assert_eq!(setup.apply(setup.file(), &mut fake), None);

        assert_eq!(outcome(&setup.paths), Some(done));
        reported(&setup.paths, Uuid::from_u128(7)).expect("reported");
        assert_eq!(outcome(&setup.paths), None);
    }

    #[test]
    fn rolls_back_when_the_new_agent_does_not_come_back_or_does_not_install() {
        let setup = setup();
        setup.prepare(&setup.file(), "0.1.0").expect("prepared");
        let mut fake = setup.fake(None);
        let reason = failed(setup.apply(setup.file(), &mut fake));
        assert!(reason.contains("did not reach the hub"), "{reason}");
        assert!(
            reason.contains(&format!("rolled back to {VERSION}")),
            "{reason}"
        );
        assert_eq!(
            fake.installed,
            vec![b"new agent".to_vec(), b"running agent".to_vec()]
        );

        // A package install that fails rolls back to the kept copy of the running release.
        let deb = Install::Deb {
            arch: "amd64".to_owned(),
        };
        setup.prepare(&deb, "0.1.0").expect("prepared");
        let mut fake = Fake {
            fail: true,
            ..setup.fake(None)
        };
        let reason = failed(setup.apply(deb, &mut fake));
        assert!(
            reason.starts_with("installing 0.1.0 failed: dpkg"),
            "{reason}"
        );
        assert_eq!(
            fake.installed,
            vec![
                b"deb of 0.1.0".to_vec(),
                format!("deb of {VERSION}").into_bytes()
            ]
        );
    }

    #[test]
    fn refuses_tampered_unsigned_old_and_foreign_releases() {
        let mut setup = setup();
        // The hub serves other bytes than the release signed.
        let tar_name = format!("headquarter-agent-0.1.0-{ISA}.tar.gz");
        let key = ("0.1.0".to_owned(), tar_name.clone());
        let genuine = setup.releases.files[&key].clone();
        let mut tampered = genuine.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 1;
        setup.releases.files.insert(key.clone(), tampered.clone());
        let reason = setup.prepare(&setup.file(), "0.1.0").expect_err("tampered");
        assert!(
            reason.contains("does not match the signed manifest"),
            "{reason}"
        );
        assert!(!setup.paths.spool.join(REQUEST).exists());
        setup.releases.files.insert(key, genuine);

        // The agent was fine but the spool changed before the updater ran.
        setup.prepare(&setup.file(), "0.1.0").expect("prepared");
        fs::write(setup.paths.spool.join(&tar_name), &tampered).expect("swap");
        let mut fake = setup.fake(Some("0.1.0"));
        let reason = failed(setup.apply(setup.file(), &mut fake));
        assert!(
            reason.contains("does not match the signed manifest"),
            "{reason}"
        );
        assert!(fake.installed.is_empty());

        // Signed by another key.
        let mut other = Releases::new();
        other.publish("0.2.0", b"evil agent");
        let mut fetch = other.fetch();
        let reason = prepare(
            &mut fetch,
            &setup.releases.keys(),
            &setup.file(),
            &setup.paths,
            Uuid::from_u128(8),
            "0.2.0",
        )
        .expect_err("foreign key");
        assert!(
            reason.contains("not from a trusted release key"),
            "{reason}"
        );

        // Not newer, and no artifact for this installation.
        let reason = setup
            .prepare(&setup.file(), VERSION)
            .expect_err("same version");
        assert!(reason.contains("is not newer"), "{reason}");
        let apk = Install::Apk {
            arch: "mips_24kc".to_owned(),
        };
        let reason = setup.prepare(&apk, "0.1.0").expect_err("no apk");
        assert_eq!(reason, "release 0.1.0 has no .apk for mips_24kc");
    }

    #[test]
    fn the_updater_trusts_no_request_the_agent_could_have_forged() {
        let setup = setup();
        let mut fake = setup.fake(Some("0.1.0"));
        // A request for the .deb of a tarball install, and one for the running version.
        setup.prepare(&setup.file(), "0.1.0").expect("prepared");
        let path = setup.paths.spool.join(REQUEST);
        let mut request: Request =
            serde_json::from_slice(&fs::read(&path).expect("read")).expect("json");
        request.target.file = "headquarter-agent_0.1.0_amd64.deb".to_owned();
        fs::write(&path, serde_json::to_vec(&request).expect("json")).expect("write");
        let reason = failed(setup.apply(setup.file(), &mut fake));
        assert!(
            reason.contains("is not the artifact for this device"),
            "{reason}"
        );

        let running = &setup.releases.files;
        let manifest =
            String::from_utf8(running[&(VERSION.to_owned(), MANIFEST.to_owned())].clone())
                .expect("text");
        let signature =
            String::from_utf8(running[&(VERSION.to_owned(), SIGNATURE.to_owned())].clone())
                .expect("text");
        let request = Request {
            command: Uuid::from_u128(9),
            target: Bundle {
                manifest,
                signature,
                file: format!("headquarter-agent-{VERSION}-{ISA}.tar.gz"),
            },
            current: None,
        };
        fs::write(&path, serde_json::to_vec(&request).expect("json")).expect("write");
        let reason = failed(setup.apply(setup.file(), &mut fake));
        assert!(reason.contains("is not newer"), "{reason}");
        assert!(fake.installed.is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn an_outcome_is_read_only_from_a_trusted_directory() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let root = std::env::temp_dir().join(format!("hq-outcome-{}", Uuid::now_v7()));
        let paths = Paths {
            spool: root.join("spool"),
            work: root.join("work"),
        };
        let done = Done {
            command: Uuid::now_v7(),
            outcome: Outcome::Applied,
        };
        let bytes = serde_json::to_vec(&done).expect("json");
        fs::create_dir_all(&paths.work).expect("work");
        fs::set_permissions(&paths.work, fs::Permissions::from_mode(0o755)).expect("mode");
        fs::write(paths.work.join(OUTCOME), &bytes).expect("outcome");
        assert_eq!(outcome(&paths), Some(done));
        // Writable by others, so another user could have made it.
        fs::set_permissions(&paths.work, fs::Permissions::from_mode(0o777)).expect("mode");
        assert_eq!(outcome(&paths), None);

        let elsewhere = root.join("elsewhere");
        fs::rename(&paths.work, &elsewhere).expect("moved");
        fs::set_permissions(&elsewhere, fs::Permissions::from_mode(0o755)).expect("mode");
        symlink(&elsewhere, &paths.work).expect("link");
        assert_eq!(outcome(&paths), None);
        fs::remove_file(&paths.work).expect("unlinked");

        // A FIFO as the folder or as the file never blocks.
        let fifo = |path: &Path| {
            let made = std::process::Command::new("mkfifo").arg(path).status();
            assert!(made.is_ok_and(|status| status.success()));
        };
        fifo(&paths.work);
        assert_eq!(outcome(&paths), None);
        fs::remove_file(&paths.work).expect("removed");
        fs::create_dir(&paths.work).expect("work");
        fs::set_permissions(&paths.work, fs::Permissions::from_mode(0o755)).expect("mode");
        fifo(&paths.work.join(OUTCOME));
        assert_eq!(outcome(&paths), None);
        let _ = fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn directories_and_files_from_others_are_refused() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let directory = std::env::temp_dir().join(format!("hq-open-{}", Uuid::now_v7()));
        let own = directory.join("own");
        private::own_directory(&own, 0o700).expect("created");
        private::own_directory(&own, 0o700).expect("still ours");
        // Another user's directory in /tmp would be writable by them; a writable one is refused.
        let shared = directory.join("shared");
        fs::create_dir(&shared).expect("created");
        fs::set_permissions(&shared, fs::Permissions::from_mode(0o777)).expect("mode");
        assert!(private::own_directory(&shared, 0o700).is_err());
        let link = directory.join("link");
        symlink(&own, &link).expect("link");
        assert!(private::own_directory(&link, 0o700).is_err());

        // A FIFO, a link or an oversized file is not read, and never blocks.
        let fifo = own.join("request.json");
        let made = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .expect("mkfifo");
        assert!(made.success());
        assert!(bounded(&fifo, SMALL_BYTES).is_err());
        let large = own.join("large");
        fs::write(&large, vec![b'x'; SMALL_BYTES + 1]).expect("write");
        assert!(bounded(&large, SMALL_BYTES).is_err());
        let file_link = own.join("linked");
        symlink(&large, &file_link).expect("link");
        assert!(bounded(&file_link, ARTIFACT_BYTES).is_err());
        fs::write(&large, b"0.1.0").expect("write");
        assert_eq!(bounded(&large, SMALL_BYTES).expect("read"), b"0.1.0");
        let _ = fs::remove_dir_all(&directory);
    }
}
