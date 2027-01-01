//! The agent's config file, set by whoever has root on the device. It holds the hub address and
//! how to reach it, and the device policy: the ceiling of what the agent may ever collect and run
//! ([ADR-010], "Where the Policy Lives"). The hub can narrow it, never widen it.
//!
//! The file is JSON on Linux and UCI on OpenWrt (`/etc/config/headquarter-agent`, one
//! `config agent` section), so `uci set` and LuCI can edit it. Both read into the same struct
//! with the same checks.
//!
//! [ADR-010]: https://github.com/host39/headquarter/blob/main/docs/adr/010-consent-and-permission-model.md

use std::collections::BTreeSet;
use std::fmt;
use std::fs;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};

use headquarter_protocol::limits::{MAX_INTERVAL, MAX_PATHS, MIN_INTERVAL};
use headquarter_protocol::{CapabilityId, FieldId, Platform, logs};
use serde::Deserialize;
use thiserror::Error;

use crate::log::Verbosity;
use crate::store::{Seal, Store};
#[cfg(not(windows))]
use crate::system::platform;
use crate::uci;

/// Where the agent looks for its config unless `--config` names another file: the UCI file on
/// OpenWrt, the JSON file elsewhere.
pub fn path() -> PathBuf {
    places().config
}

/// Where the agent keeps its files on this system.
struct Places {
    config: PathBuf,
    state: PathBuf,
    spool: PathBuf,
    updater: PathBuf,
}

/// - Linux: `/etc` and `/var/lib`.
/// - OpenWrt: the state is in `/etc/headquarter-agent`, since `/var` is in RAM and only `/etc`
///   survives a reboot (and, through `keep.d`, a sysupgrade). Updates are in RAM, below `/var/run`,
///   which only root can create entries in: flash is small.
/// - Android: the app's private storage. No backup or device-to-device transfer copies its
///   `noBackupFilesDir`, where the state is (ADR-013).
#[cfg(not(windows))]
fn places() -> Places {
    let [config, state, spool, updater] = match platform() {
        Platform::OpenWrt => [
            "/etc/config/headquarter-agent",
            "/etc/headquarter-agent",
            "/var/run/headquarter-agent/spool",
            "/var/run/headquarter-agent/update",
        ],
        Platform::Android => [
            "/data/data/com.host39.headquarter/files/config.json",
            "/data/data/com.host39.headquarter/no_backup",
            "/data/data/com.host39.headquarter/cache/update",
            "/data/data/com.host39.headquarter/cache/updater",
        ],
        Platform::MacOs => [
            "/etc/headquarter-agent/config.json",
            "/var/db/headquarter-agent",
            "/var/db/headquarter-agent/update",
            "/var/db/headquarter-agent-update",
        ],
        _ => [
            "/etc/headquarter-agent/config.json",
            "/var/lib/headquarter-agent",
            "/var/lib/headquarter-agent/update",
            "/var/lib/headquarter-agent-update",
        ],
    }
    .map(PathBuf::from);
    Places {
        config,
        state,
        spool,
        updater,
    }
}

/// Windows: all in `C:\ProgramData\headquarter-agent`, with the access rules of
/// [`crate::windows::install`].
#[cfg(windows)]
fn places() -> Places {
    let data = crate::windows::data();
    Places {
        config: data.join("config.json"),
        state: data.join("state"),
        spool: data.join("update"),
        updater: data.join("updater"),
    }
}

/// Smallest offline buffer the config may set.
const MIN_BUFFER: usize = 4 * 1024;

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// The hub's device listener as `host:port`; a name is resolved on every connect.
    pub hub: String,
    /// Local address the connection to the hub leaves from.
    #[serde(default)]
    pub source: Option<IpAddr>,
    /// Network interface the connection to the hub leaves through (`SO_BINDTODEVICE`, which
    /// needs `CAP_NET_RAW` only on kernels before 5.7).
    #[serde(default)]
    pub interface: Option<String>,
    /// The state directory: the device key, the hub pins and the last settings.
    #[serde(default = "state")]
    pub state: PathBuf,
    /// Shortest report interval in seconds this device accepts; a longer interval from the hub
    /// applies as set.
    #[serde(default)]
    pub interval: Option<u32>,
    /// Fields this device allows. Left out, every field of the platform is allowed, as ADR-010
    /// sets for a fresh install.
    #[serde(default)]
    pub fields: Option<BTreeSet<FieldId>>,
    /// Write capabilities this device allows; none by default.
    #[serde(default)]
    pub capabilities: BTreeSet<CapabilityId>,
    /// No capability runs, whatever `capabilities` lists.
    #[serde(default)]
    pub read_only: bool,
    /// Offline buffer cap in bytes; 64 KiB on OpenWrt and Android and 1 MiB on Linux by default.
    #[serde(default)]
    pub buffer: Option<usize>,
    #[serde(default)]
    pub log: Verbosity,
    /// Where the agent leaves downloads and the update request for the updater (ADR-012).
    #[serde(default = "spool")]
    pub spool: PathBuf,
    /// The updater's own directory, which the agent reads the update's outcome from.
    #[serde(default = "updater")]
    pub updater: PathBuf,
    /// Container engines to read `containers.list` from. Left out, Docker's and rootful
    /// Podman's sockets are used where they exist; empty reads none.
    #[serde(default)]
    pub containers: Option<Vec<Endpoint>>,
    /// Explicit opt-in to read firewall status from this local Unix socket.
    #[cfg(all(target_os = "linux", feature = "palladium"))]
    #[serde(default)]
    pub palladium_socket: Option<PathBuf>,
    /// Separate opt-in for a locally scoped policy snapshot.
    #[cfg(all(target_os = "linux", feature = "palladium"))]
    #[serde(default)]
    pub palladium_policy_socket: Option<PathBuf>,
    /// Separate opt-in to validate proposed firewall rules through the local management grant.
    #[cfg(all(target_os = "linux", feature = "palladium"))]
    #[serde(default)]
    pub palladium_policy_preview_socket: Option<PathBuf>,
    /// Separate opt-in for locally retained firewall Activity.
    #[cfg(all(target_os = "linux", feature = "palladium"))]
    #[serde(default)]
    pub palladium_activity_socket: Option<PathBuf>,
    /// Log file patterns this device allows, such as `/var/log/nginx/*.log`: absolute, `*` and
    /// `?` within one component. None by default; an administrator adds paths on the hub, and
    /// the agent reads only files that match a pattern here too.
    #[serde(default)]
    pub paths: BTreeSet<String>,
    /// Log line buffer cap in bytes (#52); 64 KiB on OpenWrt and 1 MiB elsewhere by default.
    /// When the hub is out of reach and the buffer is full, the oldest lines are dropped and the
    /// next batch says how many.
    #[serde(default)]
    pub log_buffer: Option<usize>,
    /// The key that seals the state files; set by the Android app for each run, never read from
    /// the file.
    #[serde(skip)]
    pub seal: Option<Seal>,
}

/// Where a container engine answers the Docker Engine API.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(try_from = "String")]
pub enum Endpoint {
    /// An absolute Unix socket path.
    Unix(PathBuf),
    /// A loopback `address:port` only, since the API is plain HTTP.
    Tcp(SocketAddr),
}

impl Endpoint {
    pub fn parse(text: &str) -> Result<Self, &'static str> {
        let text = text.trim();
        if text.starts_with('/') {
            return Ok(Self::Unix(PathBuf::from(text)));
        }
        match text.parse::<SocketAddr>() {
            Ok(address) if address.ip().is_loopback() => Ok(Self::Tcp(address)),
            _ => Err("containers must be socket paths or loopback address:port"),
        }
    }
}

impl TryFrom<String> for Endpoint {
    type Error = &'static str;

    fn try_from(text: String) -> Result<Self, Self::Error> {
        Self::parse(&text)
    }
}

impl fmt::Display for Endpoint {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unix(path) => write!(formatter, "{}", path.display()),
            Self::Tcp(address) => write!(formatter, "{address}"),
        }
    }
}

fn state() -> PathBuf {
    places().state
}

fn spool() -> PathBuf {
    places().spool
}

fn updater() -> PathBuf {
    places().updater
}

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("agent.config.unreadable {path}: {error}")]
    Read { path: PathBuf, error: io::Error },
    #[error("agent.config.invalid {path}: {error}")]
    Parse {
        path: PathBuf,
        error: serde_json::Error,
    },
    #[error("agent.config.invalid {path}: line {line}")]
    Uci { path: PathBuf, line: usize },
    #[error("agent.config.invalid {0}")]
    Value(&'static str),
}

impl Config {
    /// The directories of an agent update.
    #[cfg(feature = "update")]
    pub fn updates(&self) -> crate::update::Paths {
        crate::update::Paths {
            spool: self.spool.clone(),
            work: self.updater.clone(),
        }
    }

    /// Opens the state directory, sealed when [`Self::seal`] is set.
    pub fn store(&self) -> io::Result<Store> {
        Store::open(&self.state, self.seal.clone())
    }

    /// Reads and checks the config file.
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        let text = fs::read_to_string(path).map_err(|error| ConfigError::Read {
            path: path.to_owned(),
            error,
        })?;
        let parsed = if text.trim_start().starts_with('{') {
            serde_json::from_str(&text)
        } else {
            let json = from_uci(&text).map_err(|line| ConfigError::Uci {
                path: path.to_owned(),
                line,
            })?;
            serde_json::from_value(json)
        };
        let config: Self = parsed.map_err(|error| ConfigError::Parse {
            path: path.to_owned(),
            error,
        })?;
        config.check()?;
        Ok(config)
    }

    pub fn check(&self) -> Result<(), ConfigError> {
        let hub = self.hub.trim();
        if hub.is_empty() || !hub.contains(':') {
            return Err(ConfigError::Value("hub must be host:port"));
        }
        if self
            .interval
            .is_some_and(|interval| !(MIN_INTERVAL..=MAX_INTERVAL).contains(&interval))
        {
            return Err(ConfigError::Value("interval must be 60 to 86400 seconds"));
        }
        if self.interface.as_deref().is_some_and(|name| {
            !(1..=15).contains(&name.len())
                || !name
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
        }) {
            return Err(ConfigError::Value("interface is not an interface name"));
        }
        if self.interface.is_some() && !cfg!(any(target_os = "linux", target_os = "android")) {
            return Err(ConfigError::Value(
                "interface works on Linux only; source picks the way out by address",
            ));
        }
        if self.buffer.is_some_and(|buffer| buffer < MIN_BUFFER) {
            return Err(ConfigError::Value("buffer must be at least 4096 bytes"));
        }
        if self.log_buffer.is_some_and(|buffer| buffer < MIN_BUFFER) {
            return Err(ConfigError::Value("log_buffer must be at least 4096 bytes"));
        }
        if self.paths.len() > MAX_PATHS
            || self.paths.iter().any(|path| logs::pattern(path).is_err())
        {
            return Err(ConfigError::Value(
                "paths must be at most 32 absolute paths without . or .. components",
            ));
        }
        if !self.state.is_absolute() {
            return Err(ConfigError::Value("state must be an absolute path"));
        }
        #[cfg(all(target_os = "linux", feature = "palladium"))]
        if self
            .palladium_socket
            .as_ref()
            .is_some_and(|path| !path.is_absolute())
        {
            return Err(ConfigError::Value(
                "palladium_socket must be an absolute path",
            ));
        }
        #[cfg(all(target_os = "linux", feature = "palladium"))]
        if self
            .palladium_policy_socket
            .as_ref()
            .is_some_and(|path| !path.is_absolute())
        {
            return Err(ConfigError::Value(
                "palladium_policy_socket must be an absolute path",
            ));
        }
        #[cfg(all(target_os = "linux", feature = "palladium"))]
        if self.palladium_activity_socket.as_ref().is_some_and(|path| {
            !path.is_absolute() || path.as_os_str().as_encoded_bytes().contains(&0)
        }) {
            return Err(ConfigError::Value(
                "palladium_activity_socket must be an absolute Unix socket path",
            ));
        }
        #[cfg(all(target_os = "linux", feature = "palladium"))]
        if self
            .palladium_policy_preview_socket
            .as_ref()
            .is_some_and(|path| {
                !path.is_absolute() || path.as_os_str().as_encoded_bytes().contains(&0)
            })
        {
            return Err(ConfigError::Value(
                "palladium_policy_preview_socket must be an absolute Unix socket path",
            ));
        }
        Ok(())
    }

    /// The hub address without a scheme, as `host:port`.
    pub fn address(&self) -> &str {
        let hub = self.hub.trim();
        hub.strip_prefix("https://")
            .unwrap_or(hub)
            .trim_end_matches('/')
    }

    /// Fields the config allows on `platform`.
    pub fn allowed(&self, platform: Platform) -> BTreeSet<FieldId> {
        self.fields
            .clone()
            .unwrap_or_else(|| FieldId::ALL.iter().copied().collect())
            .into_iter()
            .filter(|field| field.field().supports(platform))
            .collect()
    }

    /// The offline buffer cap in bytes.
    pub fn buffer(&self, platform: Platform) -> usize {
        self.buffer.unwrap_or(match platform {
            // Routers have little RAM; a phone keeps the buffer in a file between runs (ADR-013).
            Platform::OpenWrt | Platform::Android => 64 * 1024,
            Platform::Linux | Platform::Windows | Platform::MacOs => 1024 * 1024,
        })
    }

    /// The log line buffer cap in bytes.
    pub fn log_buffer(&self, platform: Platform) -> usize {
        self.log_buffer.unwrap_or(match platform {
            Platform::OpenWrt | Platform::Android => 64 * 1024,
            Platform::Linux | Platform::Windows | Platform::MacOs => 1024 * 1024,
        })
    }
}

/// The JSON form of a UCI config: its one `config agent` section, `list field`, `list capability`
/// and `list path` as the `fields`, `capabilities` and `paths` arrays, `interval`, `buffer` and
/// `log_buffer` as numbers and `read_only` as a boolean. Any other key passes through as text, so the struct
/// refuses it like a JSON typo. Errors carry the line number (0 for a missing or second section).
fn from_uci(text: &str) -> Result<serde_json::Value, usize> {
    use serde_json::Value;

    let sections = uci::parse(text)?;
    let [section] = sections.as_slice() else {
        return Err(0);
    };
    if section.kind != "agent" {
        return Err(0);
    }
    let mut object = serde_json::Map::new();
    for (key, value) in &section.options {
        let value = match key.as_str() {
            "interval" | "buffer" | "log_buffer" => value
                .parse::<u64>()
                .map_or_else(|_| Value::String(value.clone()), Value::from),
            // A value that is neither yes nor no stays text, which the config refuses.
            "read_only" => match value.to_ascii_lowercase().as_str() {
                "1" | "yes" | "on" | "true" | "enabled" => Value::Bool(true),
                "0" | "no" | "off" | "false" | "disabled" => Value::Bool(false),
                _ => Value::String(value.clone()),
            },
            _ => Value::String(value.clone()),
        };
        object.insert(key.clone(), value);
    }
    for (key, values) in &section.lists {
        let key = match key.as_str() {
            "field" => "fields",
            "capability" => "capabilities",
            "path" => "paths",
            other => other,
        };
        object.insert(key.to_owned(), Value::from(values.clone()));
    }
    Ok(Value::Object(object))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(json: &str) -> Result<Config, ConfigError> {
        let config: Config = serde_json::from_str(json).map_err(|error| ConfigError::Parse {
            path: PathBuf::new(),
            error,
        })?;
        config.check()?;
        Ok(config)
    }

    #[cfg(all(target_os = "linux", feature = "palladium"))]
    #[test]
    fn firewall_socket_requires_an_explicit_absolute_path() {
        assert!(
            parse(r#"{"hub":"hub:3443"}"#)
                .unwrap()
                .palladium_socket
                .is_none()
        );
        let config =
            parse(r#"{"hub":"hub:3443","palladium_socket":"/run/firewall.sock"}"#).unwrap();
        assert_eq!(
            config.palladium_socket.as_deref(),
            Some(Path::new("/run/firewall.sock"))
        );
        assert!(parse(r#"{"hub":"hub:3443","palladium_socket":"firewall.sock"}"#).is_err());
        assert!(config.palladium_activity_socket.is_none());
        assert!(config.palladium_policy_preview_socket.is_none());
        let preview = parse(
            r#"{"hub":"hub:3443","palladium_policy_preview_socket":"/run/palladium/preview.sock"}"#,
        )
        .unwrap();
        assert_eq!(
            preview.palladium_policy_preview_socket.as_deref(),
            Some(Path::new("/run/palladium/preview.sock"))
        );
        assert!(preview.palladium_policy_socket.is_none());
        assert!(
            parse(r#"{"hub":"hub:3443","palladium_policy_preview_socket":"preview.sock"}"#)
                .is_err()
        );
        let activity = parse(
            r#"{"hub":"hub:3443","palladium_activity_socket":"/run/palladium/activity.sock"}"#,
        )
        .unwrap();
        assert_eq!(
            activity.palladium_activity_socket.as_deref(),
            Some(Path::new("/run/palladium/activity.sock"))
        );
        assert!(activity.palladium_socket.is_none());
        assert!(
            parse(r#"{"hub":"hub:3443","palladium_activity_socket":"activity.sock"}"#).is_err()
        );
        assert!(
            parse(r#"{"hub":"hub:3443","palladium_activity_socket":"/run/\u0000activity.sock"}"#)
                .is_err()
        );
    }

    #[test]
    fn a_minimal_config_takes_the_defaults() {
        let config = parse(r#"{ "hub": "https://192.168.1.10:3443/" }"#).expect("valid");
        assert_eq!(config.address(), "192.168.1.10:3443");
        assert_eq!(config.state, places().state);
        assert!(config.capabilities.is_empty() && !config.read_only);
        assert_eq!(config.buffer(Platform::OpenWrt), 64 * 1024);
        assert_eq!(config.buffer(Platform::Linux), 1024 * 1024);
        let linux = config.allowed(Platform::Linux);
        assert!(linux.contains(&FieldId::Containers) && !linux.contains(&FieldId::Leases));
        assert_eq!(config.containers, None);
        assert!(config.paths.is_empty());
        assert_eq!(config.log_buffer(Platform::OpenWrt), 64 * 1024);
        assert_eq!(config.log_buffer(Platform::Linux), 1024 * 1024);
        let proxied = parse(
            r#"{ "hub": "hub:3443", "containers": ["/run/proxy/docker.sock", "127.0.0.1:2375"] }"#,
        )
        .expect("valid");
        assert_eq!(
            proxied.containers,
            Some(vec![
                Endpoint::Unix(PathBuf::from("/run/proxy/docker.sock")),
                Endpoint::Tcp("127.0.0.1:2375".parse().expect("address")),
            ])
        );
    }

    #[test]
    fn lists_narrow_the_fields_to_the_platform() {
        let config = parse(
            r#"{ "hub": "hub:3443", "fields": ["device.hostname", "router.leases"],
                 "capabilities": ["dns.servers"], "source": "10.0.0.2",
                 "interval": 600, "log": "debug" }"#,
        )
        .expect("valid");
        assert_eq!(
            config.allowed(Platform::Linux),
            BTreeSet::from([FieldId::Hostname])
        );
        assert_eq!(
            config.capabilities,
            BTreeSet::from([CapabilityId::DnsServers])
        );
    }

    #[test]
    fn refuses_typos_unknown_ids_and_bad_values() {
        for json in [
            r#"{ "hub": "hub:3443", "fileds": [] }"#,
            r#"{ "hub": "hub:3443", "fields": ["device.color"] }"#,
            r#"{ "hub": "hub" }"#,
            r#"{ "hub": "hub:3443", "interval": 10 }"#,
            r#"{ "hub": "hub:3443", "interface": "eth0; reboot" }"#,
            r#"{ "hub": "hub:3443", "buffer": 100 }"#,
            r#"{ "hub": "hub:3443", "state": "relative" }"#,
            r#"{ "hub": "hub:3443", "containers": ["192.168.1.5:2375"] }"#,
            r#"{ "hub": "hub:3443", "containers": ["docker.sock"] }"#,
            r#"{ "hub": "hub:3443", "paths": ["var/log/*.log"] }"#,
            r#"{ "hub": "hub:3443", "paths": ["/var/log/../shadow"] }"#,
            r#"{ "hub": "hub:3443", "log_buffer": 10 }"#,
        ] {
            assert!(parse(json).is_err(), "{json}");
        }
    }

    fn uci(text: &str) -> Result<Config, String> {
        let json = from_uci(text).map_err(|line| format!("line {line}"))?;
        let config: Config = serde_json::from_value(json).map_err(|error| error.to_string())?;
        config.check().map_err(|error| error.to_string())?;
        Ok(config)
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn reads_the_uci_form() {
        let config = uci("\
config agent 'agent'
\toption hub '192.168.1.10:3443'
\toption interface 'wg0'
\toption interval '600'
\toption read_only '1'
\toption state '/etc/headquarter-agent'
\tlist field 'device.hostname'
\tlist field 'router.leases'
\tlist capability 'dns.servers'
\tlist path '/var/log/app/*.log'
\toption log_buffer '32768'
")
        .expect("valid");
        assert_eq!(config.address(), "192.168.1.10:3443");
        assert_eq!(config.interval, Some(600));
        assert!(config.read_only);
        assert_eq!(
            config.allowed(Platform::OpenWrt),
            BTreeSet::from([FieldId::Hostname, FieldId::Leases])
        );
        assert_eq!(
            config.capabilities,
            BTreeSet::from([CapabilityId::DnsServers])
        );
        assert_eq!(
            config.paths,
            BTreeSet::from(["/var/log/app/*.log".to_owned()])
        );
        assert_eq!(config.log_buffer, Some(32 * 1024));
        assert!(uci("config agent\n option hub 'hub:3443'\n option read_only 'ture'\n").is_err());
        let all = uci("config agent\n option hub 'hub:3443'\n").expect("valid");
        assert!(all.fields.is_none() && !all.read_only);
    }

    #[test]
    fn refuses_bad_uci() {
        for text in [
            "config agent\n option hub 'hub:3443'\n option hubb 'x'\n",
            "config agent\n option hub 'hub:3443'\n list field 'device.color'\n",
            "config agent\n option hub 'hub:3443'\n option interval 'often'\n",
            "config agent\n option hub 'hub:3443'\nconfig agent\n option hub 'b:1'\n",
            "config other\n option hub 'hub:3443'\n",
            "config agent\n option hub 'hub:3443\n",
        ] {
            assert!(uci(text).is_err(), "{text}");
        }
    }
}
