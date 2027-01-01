//! Capability modules: collectors read catalog fields, tails read new log lines, actuators carry
//! out write capabilities. Each module sits behind a Cargo feature, so a router build carries
//! only what it needs. The agent core calls a collector only for fields in the effective policy,
//! a tail only with the effective policy, and an actuator only for a command the policy permits;
//! whatever a module returns outside the policy is dropped.

#[cfg(all(target_os = "linux", feature = "apps"))]
pub mod apps;
#[cfg(all(target_os = "linux", feature = "router"))]
pub mod changes;
#[cfg(all(target_os = "linux", feature = "containers"))]
pub mod containers;
#[cfg(all(target_os = "linux", feature = "device"))]
pub mod device;
#[cfg(all(unix, feature = "logs"))]
pub mod files;
#[cfg(all(target_os = "linux", feature = "health"))]
pub mod health;
#[cfg(all(target_os = "linux", feature = "logs"))]
pub mod journal;
#[cfg(all(target_os = "linux", feature = "logs"))]
pub mod logread;
#[cfg(target_os = "macos")]
pub mod macos;
#[cfg(all(target_os = "linux", feature = "router"))]
pub mod names;
#[cfg(all(target_os = "linux", feature = "network"))]
pub mod network;
#[cfg(all(target_os = "linux", feature = "palladium"))]
pub mod palladium;
#[cfg(all(target_os = "linux", feature = "router"))]
pub mod router;
#[cfg(all(target_os = "linux", feature = "services"))]
pub mod services;
#[cfg(all(target_os = "linux", feature = "services"))]
pub mod smart;
#[cfg(all(target_os = "linux", feature = "network"))]
pub mod tailnet;
#[cfg(windows)]
pub mod windows;

use std::collections::{BTreeMap, BTreeSet};

#[cfg(all(unix, feature = "logs"))]
use headquarter_protocol::Level;
use headquarter_protocol::{
    Action, CapabilityId, DevicePolicy, FieldId, Line, Outcome, Platform, Policy, Refusal, Value,
    logs,
};

use crate::agent;
use crate::config::Config;
use crate::system::clean;

/// The homepage of a host39 app starts with this, after the scheme.
pub const HOMEPAGE: &str = "github.com/host39/";

/// DMI strings firmware vendors leave in place of a real name.
const PLACEHOLDERS: &[&str] = &[
    "To Be Filled By O.E.M.",
    "To be filled by O.E.M.",
    "System Product Name",
    "System manufacturer",
    "Default string",
    "Not Specified",
    "Not Applicable",
    "None",
    "Unknown",
    "OEM",
];

/// A maker or model the firmware names, unless the vendor left a placeholder.
pub fn real_name(value: &str) -> Option<String> {
    clean(value).filter(|value| !PLACEHOLDERS.contains(&value.as_str()))
}

/// Reads catalog fields.
pub trait Collector {
    /// Fields this module can read on `platform`.
    fn fields(&self, platform: Platform) -> Vec<FieldId>;

    /// Fields of [`Self::fields`] this machine has no source for (no battery, no sensors, no
    /// package database), checked once at start. They go to the hub as unavailable.
    fn unavailable(&self, _platform: Platform) -> Vec<FieldId> {
        Vec::new()
    }

    /// Adds the values of the `wanted` fields it can read now. A field it cannot read at this
    /// moment is left out, never guessed or reported empty.
    fn collect(&mut self, wanted: &BTreeSet<FieldId>, values: &mut BTreeMap<FieldId, Value>);
}

/// Reads new log lines (#36).
pub trait Tail {
    /// Log fields this module reads on `platform`.
    fn fields(&self, platform: Platform) -> Vec<FieldId>;

    /// Fields of [`Self::fields`] this machine has no source for, checked once at start.
    fn unavailable(&self, _platform: Platform) -> Vec<FieldId> {
        Vec::new()
    }

    /// Whether it reads files at the paths of the policy.
    fn files(&self) -> bool {
        false
    }

    /// Adds the lines written since the last call by the sources `policy` (the effective policy)
    /// shares, at or above each source's minimum level. A source starts at its end when it is
    /// first shared, or shared again, so nothing written before is sent.
    fn read(&mut self, policy: &Policy, lines: &mut Vec<Line>);

    /// Lines it could not take since the last call, such as entries too long to read.
    fn skipped(&mut self) -> u64 {
        0
    }
}

/// The level a line names where programs write it, for sources without their own: `level=warn`,
/// `"level":"warn"`, or a word such as `ERROR`, `[warn]` or `error:` near the start, behind the
/// time. `None` when it names none there. Words in the rest of the text do not count: anyone who
/// can have a request logged could otherwise choose its level.
#[cfg(all(unix, feature = "logs"))]
pub fn level(message: &str) -> Option<Level> {
    let start = &message[..message.floor_char_boundary(160)];
    if start.starts_with('{') {
        let value = start.split_once("\"level\":")?.1.trim_start();
        return named(value.strip_prefix('"')?.split('"').next()?);
    }
    let tokens: Vec<&str> = start.split_whitespace().take(8).collect();
    let pair = |token: &str| {
        token
            .strip_prefix("level=")
            .and_then(|value| named(value.trim_matches('"')))
    };
    // logfmt, such as `time="..." level=error`.
    if tokens
        .first()
        .is_some_and(|first| first.starts_with("time=") || first.starts_with("ts="))
    {
        return tokens.iter().find_map(|token| pair(token));
    }
    // An access log starts with who asked, and the rest is what they chose.
    if tokens
        .iter()
        .take(2)
        .any(|token| token.parse::<std::net::IpAddr>().is_ok())
    {
        return None;
    }
    let mut words = 0;
    let mut before = "";
    for token in tokens {
        if token.starts_with("level=") {
            return pair(token);
        }
        // What follows a quote is text somebody else may have chosen.
        if token.contains(['"', '\'']) {
            break;
        }
        let mut word = token.trim_matches(|character: char| !character.is_ascii_alphanumeric());
        let bracketed = token.starts_with(['[', '<']) && token.ends_with([']', '>', ':']);
        if bracketed {
            // A module in front, as in `[core:error]`.
            word = word.rsplit(':').next().unwrap_or(word);
        }
        // Behind a program's tag or a separator.
        let tagged = (before.ends_with(':') || before == "-")
            && (token.ends_with(':') || word.chars().all(|c| c.is_ascii_uppercase()));
        let dated = token.contains(|character: char| character.is_ascii_digit());
        if let Some(level) =
            named(word).filter(|_| (words == 0 && !dated) || (bracketed && words <= 2) || tagged)
        {
            return Some(level);
        }
        if !dated {
            words += 1;
        }
        before = token;
    }
    None
}

#[cfg(all(unix, feature = "logs"))]
fn named(word: &str) -> Option<Level> {
    match word.to_ascii_uppercase().as_str() {
        "FATAL" | "PANIC" | "CRIT" | "CRITICAL" | "ERR" | "ERROR" | "EMERG" | "ALERT" => {
            Some(Level::Error)
        }
        "WARN" | "WARNING" => Some(Level::Warning),
        "INFO" | "NOTICE" => Some(Level::Info),
        "DEBUG" | "TRACE" => Some(Level::Debug),
        _ => None,
    }
}

/// Carries out one write capability.
pub trait Actuator {
    fn capability(&self) -> CapabilityId;

    /// Applies a validated action of [`Self::capability`]. The error is the reason the hub
    /// shows: one line, no secrets.
    fn apply(&mut self, action: &Action) -> Result<(), String>;
}

/// The modules compiled into this build.
#[derive(Default)]
pub struct Modules {
    pub collectors: Vec<Box<dyn Collector>>,
    pub tails: Vec<Box<dyn Tail>>,
    pub actuators: Vec<Box<dyn Actuator>>,
}

impl Modules {
    /// The modules of the enabled features, reading this computer.
    #[cfg(windows)]
    pub fn builtin(_config: &Config) -> Self {
        Self {
            collectors: crate::modules::windows::collectors(),
            ..Self::default()
        }
    }

    /// The modules of the enabled features, reading this Mac.
    #[cfg(target_os = "macos")]
    #[cfg_attr(
        not(feature = "logs"),
        expect(unused_variables, reason = "only the log files read the config")
    )]
    pub fn builtin(config: &Config) -> Self {
        Self {
            collectors: crate::modules::macos::collectors(),
            #[cfg(feature = "logs")]
            tails: vec![Box::new(crate::modules::files::Files::new(
                config.paths.clone(),
            ))],
            ..Self::default()
        }
    }

    /// The modules of the enabled features, reading the machine under `/`.
    #[cfg(not(any(windows, target_os = "macos")))]
    #[cfg_attr(
        not(any(feature = "containers", feature = "logs", feature = "router")),
        expect(
            unused_variables,
            reason = "only containers, log files and router actuators read the config"
        )
    )]
    pub fn builtin(config: &Config) -> Self {
        // A build without modules, such as the Android core (ADR-013), adds nothing.
        #[cfg_attr(
            not(any(
                feature = "device",
                feature = "health",
                feature = "network",
                feature = "apps",
                feature = "containers",
                feature = "services",
                feature = "router",
                feature = "logs"
            )),
            expect(unused_mut)
        )]
        let mut modules = Self::default();
        #[cfg(feature = "device")]
        modules
            .collectors
            .push(Box::new(crate::modules::device::Device::new("/")));
        #[cfg(feature = "health")]
        modules
            .collectors
            .push(Box::new(crate::modules::health::Health::new(
                "/",
                crate::modules::health::usage,
            )));
        #[cfg(feature = "network")]
        modules
            .collectors
            .push(Box::new(crate::modules::network::Network::new(
                "/",
                crate::netlink::addresses,
            )));
        #[cfg(feature = "network")]
        modules
            .collectors
            .push(Box::new(crate::modules::tailnet::Tailnet::new("/")));
        #[cfg(feature = "apps")]
        modules
            .collectors
            .push(Box::new(crate::modules::apps::Apps::new("/")));
        #[cfg(feature = "containers")]
        modules
            .collectors
            .push(Box::new(crate::modules::containers::Containers::new(
                std::path::Path::new("/"),
                config.containers.as_deref(),
            )));
        #[cfg(feature = "services")]
        {
            let root = std::path::Path::new("/");
            modules
                .collectors
                .push(Box::new(crate::modules::services::Services::new(root)));
            modules
                .collectors
                .push(Box::new(crate::modules::smart::Smart::new(root)));
        }
        #[cfg(feature = "router")]
        modules
            .collectors
            .push(Box::new(crate::modules::router::Router::new(
                "/",
                crate::wireguard::peers,
            )));
        #[cfg(feature = "logs")]
        {
            let root = std::path::Path::new("/");
            modules
                .tails
                .push(Box::new(crate::modules::journal::Journal::find(root)));
            modules
                .tails
                .push(Box::new(crate::modules::logread::Logread::find(root)));
            modules
                .tails
                .push(Box::new(crate::modules::files::Files::new(
                    config.paths.clone(),
                )));
        }
        #[cfg(all(feature = "logs", feature = "containers"))]
        modules
            .tails
            .push(Box::new(crate::modules::containers::ContainerLogs::new(
                std::path::Path::new("/"),
                config.containers.as_deref(),
            )));
        #[cfg(feature = "router")]
        if !config.read_only {
            for changes in crate::modules::changes::Changes::builtin() {
                modules.actuators.push(Box::new(changes));
            }
            if let Some(names) = crate::modules::names::Names::builtin() {
                modules.actuators.push(Box::new(names));
            }
        }
        modules
    }

    /// Fields some module can read on `platform`.
    pub fn fields(&self, platform: Platform) -> BTreeSet<FieldId> {
        self.collectors
            .iter()
            .flat_map(|collector| collector.fields(platform))
            .chain(self.tails.iter().flat_map(|tail| tail.fields(platform)))
            .filter(|field| field.field().supports(platform))
            .collect()
    }

    /// New log lines of the sources `policy` (the effective policy) shares, at or above their
    /// minimum levels; nothing else, whatever a tail adds.
    /// Lines the tails could not take since the last call.
    pub fn skipped(&mut self) -> u64 {
        self.tails.iter_mut().map(|tail| tail.skipped()).sum()
    }

    pub fn read(&mut self, policy: &Policy) -> Vec<Line> {
        let mut lines = Vec::new();
        for tail in &mut self.tails {
            tail.read(policy, &mut lines);
        }
        lines.retain(|line| {
            let minimum = match (line.source.field(), &line.path) {
                (Some(field), None) if policy.fields.contains(&field) => Some(policy.level(field)),
                (None, Some(path)) if logs::matches(path, &line.name) => {
                    policy.paths.get(path).copied()
                }
                _ => None,
            };
            minimum.is_some_and(|minimum| line.level >= minimum)
        });
        lines
    }

    /// Capabilities some module carries out on `platform`, and `agent.update` when the build has
    /// the updater, which the agent core runs itself since it needs the hub connection.
    pub fn capabilities(&self, config: &Config, platform: Platform) -> BTreeSet<CapabilityId> {
        if config.read_only {
            return BTreeSet::new();
        }
        let actuators = self.actuators.iter().map(|actuator| actuator.capability());
        #[cfg(feature = "update")]
        let actuators = actuators.chain([CapabilityId::AgentUpdate]);
        actuators
            .filter(|capability| capability.supports(platform))
            .collect()
    }

    /// The values of the `wanted` fields; nothing outside them, whatever a module adds.
    pub fn collect(&mut self, wanted: &BTreeSet<FieldId>) -> BTreeMap<FieldId, Value> {
        let mut values = BTreeMap::new();
        for collector in &mut self.collectors {
            collector.collect(wanted, &mut values);
        }
        values.retain(|field, value| wanted.contains(field) && value.check(*field).is_ok());
        values
    }

    pub fn actuator(&mut self, capability: CapabilityId) -> Option<&mut dyn Actuator> {
        self.actuators
            .iter_mut()
            .find(|actuator| actuator.capability() == capability)
            .map(|actuator| &mut **actuator as &mut dyn Actuator)
    }

    /// Runs a permitted action on the actuator of its capability.
    pub fn apply(&mut self, action: &Action) -> Outcome {
        match self.actuator(action.capability()) {
            None => Outcome::Refused {
                reason: Refusal::Unsupported,
            },
            Some(actuator) => match actuator.apply(action) {
                Ok(()) => Outcome::Applied,
                Err(reason) => Outcome::Failed {
                    reason: agent::clean(&reason),
                },
            },
        }
    }

    /// The device policy: what the config allows and this build can do. Entries the build
    /// cannot serve are left out, so the portal never offers a switch the device cannot honour;
    /// allowed fields this machine has no source for are listed as unavailable instead.
    pub fn policy(&self, config: &Config, platform: Platform) -> DevicePolicy {
        let missing: BTreeSet<FieldId> = self
            .collectors
            .iter()
            .flat_map(|collector| collector.unavailable(platform))
            .chain(
                self.tails
                    .iter()
                    .flat_map(|tail| tail.unavailable(platform)),
            )
            .collect();
        let (unavailable, fields): (BTreeSet<FieldId>, BTreeSet<FieldId>) = config
            .allowed(platform)
            .intersection(&self.fields(platform))
            .copied()
            .partition(|field| missing.contains(field));
        let capabilities = if config.read_only {
            BTreeSet::new()
        } else {
            let supported = self.capabilities(config, platform);
            for capability in config.capabilities.difference(&supported) {
                tracing::warn!(capability = %capability, "agent.config.capability-unsupported");
            }
            config
                .capabilities
                .intersection(&supported)
                .copied()
                .collect()
        };
        let paths = if platform.log_files() && self.tails.iter().any(|tail| tail.files()) {
            config.paths.clone()
        } else {
            BTreeSet::new()
        };
        DevicePolicy {
            read_only: config.read_only,
            fields,
            unavailable,
            capabilities,
            paths,
            interval: config.interval,
        }
    }
}

/// A fixture machine under `apps/agent/fixtures`: `laptop` (Debian, battery, sensors, WireGuard
/// and Tailscale), `router` (OpenWrt) and `server` (a bare machine missing most sources).
#[cfg(test)]
pub fn fixture(name: &str) -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("fixtures")
        .join(name)
}

#[cfg(test)]
mod tests {
    use headquarter_protocol::{DnsServers, Policy};

    use super::*;

    struct Fixed;

    impl Collector for Fixed {
        fn fields(&self, _platform: Platform) -> Vec<FieldId> {
            vec![FieldId::Cpu, FieldId::Leases]
        }

        fn collect(&mut self, _wanted: &BTreeSet<FieldId>, values: &mut BTreeMap<FieldId, Value>) {
            // A careless module that adds everything, and one bad value.
            values.insert(FieldId::Cpu, Value::Number(5.0));
            values.insert(FieldId::Memory, Value::Number(500.0));
            values.insert(FieldId::Load, Value::Number(1.0));
        }
    }

    /// Serves the battery on a machine without one.
    struct Mains;

    impl Collector for Mains {
        fn fields(&self, _platform: Platform) -> Vec<FieldId> {
            vec![FieldId::Battery, FieldId::Load]
        }

        fn unavailable(&self, _platform: Platform) -> Vec<FieldId> {
            vec![FieldId::Battery]
        }

        fn collect(&mut self, _wanted: &BTreeSet<FieldId>, values: &mut BTreeMap<FieldId, Value>) {
            values.insert(FieldId::Load, Value::Number(0.5));
        }
    }

    struct Dns;

    impl Actuator for Dns {
        fn capability(&self) -> CapabilityId {
            CapabilityId::DnsServers
        }

        fn apply(&mut self, _action: &Action) -> Result<(), String> {
            Ok(())
        }
    }

    fn modules() -> Modules {
        Modules {
            collectors: vec![Box::new(Fixed)],
            tails: Vec::new(),
            actuators: vec![Box::new(Dns)],
        }
    }

    fn config(json: &str) -> Config {
        serde_json::from_str(json).expect("config")
    }

    #[test]
    fn collects_only_wanted_valid_values() {
        let wanted = BTreeSet::from([FieldId::Cpu, FieldId::Memory]);
        let values = modules().collect(&wanted);
        assert_eq!(values, BTreeMap::from([(FieldId::Cpu, Value::Number(5.0))]));
    }

    #[test]
    #[cfg(all(target_os = "linux", feature = "router"))]
    fn read_only_keeps_router_collectors_without_write_modules() {
        let mut config = config(r#"{ "hub": "h:1" }"#);
        let normal = Modules::builtin(&config);
        let router = Platform::OpenWrt;
        let supported = normal.capabilities(&config, router);
        assert!(supported.contains(&CapabilityId::DnsServers));
        assert_eq!(
            supported.contains(&CapabilityId::AgentUpdate),
            cfg!(feature = "update")
        );
        assert!(normal.policy(&config, router).capabilities.is_empty());

        config.capabilities = supported;
        assert_eq!(
            normal.policy(&config, router).capabilities,
            config.capabilities
        );
        config.read_only = true;
        let read_only = Modules::builtin(&config);
        assert!(read_only.actuators.is_empty());
        assert!(read_only.capabilities(&config, router).is_empty());
        assert_eq!(read_only.fields(router), normal.fields(router));
        assert!(read_only.fields(router).contains(&FieldId::Leases));
    }

    #[test]
    fn the_device_policy_is_what_the_config_allows_and_the_build_serves() {
        let modules = modules();
        let policy = modules.policy(
            &config(r#"{ "hub": "h:1", "capabilities": ["dns.servers", "routes.static"] }"#),
            Platform::OpenWrt,
        );
        assert_eq!(
            policy.fields,
            BTreeSet::from([FieldId::Cpu, FieldId::Leases])
        );
        assert_eq!(
            policy.capabilities,
            BTreeSet::from([CapabilityId::DnsServers])
        );
        assert!(policy.validate(Platform::OpenWrt).is_ok());

        let linux = modules.policy(&config(r#"{ "hub": "h:1" }"#), Platform::Linux);
        assert_eq!(linux.fields, BTreeSet::from([FieldId::Cpu]));
        assert!(linux.capabilities.is_empty());

        let mains = Modules {
            collectors: vec![Box::new(Fixed), Box::new(Mains)],
            tails: Vec::new(),
            actuators: Vec::new(),
        };
        let laptop = mains.policy(&config(r#"{ "hub": "h:1" }"#), Platform::Linux);
        assert_eq!(laptop.fields, BTreeSet::from([FieldId::Cpu, FieldId::Load]));
        assert_eq!(laptop.unavailable, BTreeSet::from([FieldId::Battery]));
        assert!(laptop.validate(Platform::Linux).is_ok());
        // A field the config does not allow is neither readable nor unavailable.
        let narrow = mains.policy(
            &config(r#"{ "hub": "h:1", "fields": ["health.cpu"] }"#),
            Platform::Linux,
        );
        assert_eq!(narrow.fields, BTreeSet::from([FieldId::Cpu]));
        assert!(narrow.unavailable.is_empty());

        let read_only = modules.policy(
            &config(r#"{ "hub": "h:1", "read_only": true, "capabilities": ["dns.servers"] }"#),
            Platform::OpenWrt,
        );
        assert!(read_only.read_only && read_only.capabilities.is_empty());
        let action = Action::DnsServers(DnsServers {
            servers: Vec::new(),
        });
        assert!(
            read_only
                .permit(&Policy::default(), action.capability())
                .is_err()
        );
    }
}

#[cfg(all(test, unix, feature = "logs"))]
mod level_tests {
    use super::*;

    #[test]
    fn a_level_counts_only_where_programs_write_it() {
        for (line, expected) in [
            ("ERROR upstream", Some(Level::Error)),
            ("2026/12/19 10:00:00 [warn] 1#1: slow", Some(Level::Warning)),
            ("2026-12-19T10:00:00Z level=debug msg=x", Some(Level::Debug)),
            (r#"{"time":1,"level":"error"}"#, Some(Level::Error)),
            ("[Fri Dec 19] [core:error] failed", Some(Level::Error)),
            (
                "Dec 19 10:00:00 nas app: WARNING full",
                Some(Level::Warning),
            ),
            (
                r#"10.0.0.9 - - [19/Dec/2026] "GET /admin?debug HTTP/1.1" 200"#,
                None,
            ),
            ("GET /admin?debug 200", None),
            ("user asked to trace the parcel", None),
            (
                r#"10.0.0.9 - DEBUG [19/Dec/2026] "GET / HTTP/1.1" 200"#,
                None,
            ),
            (
                "Dec 19 10:00:00 nas sshd[123]: Invalid user DEBUG from x",
                None,
            ),
            ("GET /x:debug) 200", None),
            (
                r#"time="2026-12-19T10:00:00Z" level=error msg=x"#,
                Some(Level::Error),
            ),
            (r#"{"level": "ERROR", "msg": "x"}"#, Some(Level::Error)),
            (
                "2026-12-19 10:00:00 - app - ERROR - failed",
                Some(Level::Error),
            ),
        ] {
            assert_eq!(level(line), expected, "{line}");
        }
    }
}
