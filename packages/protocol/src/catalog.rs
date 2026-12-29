//! The field catalog and the write capabilities of the first release ([ADR-010]).
//!
//! A value can travel only under a [`FieldId`], so anything without an id here (call logs,
//! contacts, browsing history, network traffic logs, location) cannot be sent. Log sources are
//! fields too (`logs.*`): their lines travel in [`Logs`](crate::Logs) messages, never in
//! reports. Log files an administrator adds have no field id; each path is its own switch in
//! the policies ([`Policy::paths`](crate::Policy), [`DevicePolicy::paths`](crate::DevicePolicy)).
//!
//! [ADR-010]: https://github.com/host39/headquarter/blob/main/docs/adr/010-consent-and-permission-model.md

use crate::ids::ids;

ids! {
    /// The operating system family an agent runs on. Enrollment tokens bind the device type to it.
    pub enum Platform {
        Linux => "linux",
        OpenWrt => "openwrt",
        /// A phone or tablet: the agent runs in the background of an app ([ADR-013]).
        ///
        /// [ADR-013]: https://github.com/host39/headquarter/blob/main/docs/adr/013-android-agent-without-ui.md
        Android => "android",
        /// The agent runs as a Windows service ([ADR-017]).
        ///
        /// [ADR-017]: https://github.com/host39/headquarter/blob/main/docs/adr/017-windows-agent.md
        Windows => "windows",
        /// The agent runs as a launch daemon ([ADR-018]).
        ///
        /// [ADR-018]: https://github.com/host39/headquarter/blob/main/docs/adr/018-macos-agent.md
        MacOs => "macos",
    }
}

impl Platform {
    /// Whether the agent long polls. A phone polls with a wait of 0 at its report cadence instead,
    /// since the system runs it as a periodic job ([ADR-013]).
    ///
    /// [ADR-013]: https://github.com/host39/headquarter/blob/main/docs/adr/013-android-agent-without-ui.md
    pub const fn long_polls(self) -> bool {
        !matches!(self, Self::Android)
    }

    /// Whether the agent reads log files at the paths of the policies. Phones have none it may
    /// read, and Windows programs log to the Event Log, which is no source yet.
    pub const fn log_files(self) -> bool {
        matches!(self, Self::Linux | Self::OpenWrt | Self::MacOs)
    }
}

const ALL: &[Platform] = Platform::ALL;
/// Where a system-wide CPU source exists: apps on Android cannot read `/proc/stat`.
const CPU: &[Platform] = &[
    Platform::Linux,
    Platform::OpenWrt,
    Platform::Windows,
    Platform::MacOs,
];
/// Windows has no load average.
const LOAD: &[Platform] = &[Platform::Linux, Platform::OpenWrt, Platform::MacOs];
/// Windows and macOS give temperatures only to drivers and private interfaces.
const SENSORS: &[Platform] = &[Platform::Linux, Platform::OpenWrt, Platform::Android];
/// Where ZTNET installs its network component beside the agent.
const TAILNET: &[Platform] = &[Platform::Linux, Platform::OpenWrt];
/// Systems the agent reads swap, inodes and the 5 minute load on, for alerts (#167).
const UNIX: &[Platform] = &[Platform::Linux, Platform::OpenWrt];
const LINUX: &[Platform] = &[Platform::Linux];
const OPENWRT: &[Platform] = &[Platform::OpenWrt];
const ANDROID: &[Platform] = &[Platform::Android];

/// The group a field is listed under.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Category {
    Device,
    Health,
    Network,
    Apps,
    Containers,
    Services,
    Router,
    Logs,
}

/// Sets a field's default in the owner policy at enrollment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Class {
    /// Describes the machine, not a person. Shared by default.
    Standard,
    /// Describes people or what they do. Shared by default only when the owner created the
    /// enrollment token.
    Personal,
}

impl Class {
    /// Whether a field of this class starts shared in the owner policy.
    pub const fn shared_by_default(self, owner_created_token: bool) -> bool {
        match self {
            Self::Standard => true,
            Self::Personal => owner_created_token,
        }
    }
}

/// The unit of a numeric value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unit {
    /// 0 to 100.
    Percent,
    /// Seconds from 0 to 1e11.
    Seconds,
    /// Degrees Celsius from -273.15 to 10000.
    Celsius,
    /// Load average: runnable tasks averaged over one or five minutes, 0 to 1e6.
    Load,
}

/// The shape of a field's [`Value`](crate::Value).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// One number.
    Number(Unit),
    /// Numbers keyed by instance: disk use per mount, temperature per sensor.
    Gauges(Unit),
    /// One line of text.
    Text,
    /// A list of text.
    List,
    /// Rows of text keyed by these columns; a row may leave a column out.
    Records(&'static [&'static str]),
    /// A log source: its lines travel in [`Logs`](crate::Logs), so a report holds no value for it.
    Lines,
}

/// One catalog entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Field {
    pub id: FieldId,
    pub category: Category,
    pub class: Class,
    pub kind: Kind,
    /// Whether the hub may keep history for it (numeric gauges only, [ADR-011]); otherwise the
    /// hub keeps the latest value only.
    ///
    /// [ADR-011]: https://github.com/host39/headquarter/blob/main/docs/adr/011-metric-and-log-storage.md
    pub history: bool,
    /// Where the field exists; elsewhere it shows as Not Supported.
    pub platforms: &'static [Platform],
}

impl Field {
    /// Whether the field exists on `platform`.
    pub fn supports(&self, platform: Platform) -> bool {
        self.platforms.contains(&platform)
    }
}

ids! {
    /// A read field. The id is short, stable and dotted.
    pub enum FieldId {
        Hostname => "device.hostname",
        Os => "device.os",
        Kernel => "device.kernel",
        Model => "device.model",
        Uptime => "device.uptime",
        Lock => "device.lock",
        Cpu => "health.cpu",
        Memory => "health.memory",
        Load => "health.load",
        /// The load average over 5 minutes.
        Load5 => "health.load5",
        Swap => "health.swap",
        Disk => "health.disk",
        /// Inodes in use per mount.
        Inodes => "health.inodes",
        /// What each disk says about itself (SMART).
        Smart => "health.smart",
        Temperature => "health.temperature",
        Battery => "health.battery",
        Addresses => "net.addresses",
        Dns => "net.dns",
        /// The ZTNET network component's status: the local Tailscale daemon (ADR-006).
        Tailnet => "net.tailnet",
        Apps => "apps.host39",
        Containers => "containers.list",
        /// The systemd services that failed or restarted.
        Services => "services.list",
        Hosts => "router.hosts",
        Routes => "router.routes",
        Leases => "router.leases",
        Peers => "router.peers",
        Firewall => "router.firewall",
        /// The systemd journal.
        Journal => "logs.journal",
        /// Docker container logs.
        DockerLogs => "logs.docker",
        /// Podman container logs.
        PodmanLogs => "logs.podman",
        /// OpenWrt's system log (`logread`).
        Logread => "logs.logread",
    }
}

impl FieldId {
    /// Whether this field is a log source.
    pub const fn is_log(self) -> bool {
        matches!(self.field().kind, Kind::Lines)
    }
}

impl FieldId {
    /// The catalog entry for this id.
    pub const fn field(self) -> Field {
        use Category::{Apps, Containers, Device, Health, Logs, Network, Router, Services};
        use Class::{Personal, Standard};
        use Kind::{Gauges, Lines, List, Number, Records, Text};
        use Unit::{Celsius, Load, Percent, Seconds};

        let (category, class, kind, history, platforms) = match self {
            Self::Hostname | Self::Os | Self::Kernel | Self::Model => {
                (Device, Standard, Text, false, ALL)
            }
            Self::Uptime => (Device, Standard, Number(Seconds), false, ALL),
            // `Secured` when a PIN, pattern, password or SIM lock is set, else `Not Secured`.
            Self::Lock => (Device, Standard, Text, false, ANDROID),
            Self::Cpu => (Health, Standard, Number(Percent), true, CPU),
            Self::Memory | Self::Battery => (Health, Standard, Number(Percent), true, ALL),
            Self::Load => (Health, Standard, Number(Load), true, LOAD),
            Self::Load5 => (Health, Standard, Number(Load), false, UNIX),
            Self::Swap => (Health, Standard, Number(Percent), true, UNIX),
            Self::Disk => (Health, Standard, Gauges(Percent), true, ALL),
            Self::Inodes => (Health, Standard, Gauges(Percent), false, UNIX),
            // `health` is `Passed` or `Failed`; `problem` says what is wrong, also on a disk that
            // still passes.
            Self::Smart => (
                Health,
                Standard,
                Records(&["disk", "model", "health", "problem"]),
                false,
                LINUX,
            ),
            Self::Temperature => (Health, Standard, Gauges(Celsius), true, SENSORS),
            Self::Addresses => (
                Network,
                Standard,
                Records(&["interface", "address", "kind"]),
                false,
                ALL,
            ),
            Self::Dns => (Network, Standard, List, false, ALL),
            // One row: `state` (`Running`, `Stopped`, `NeedsLogin`, `NeedsMachineAuth`,
            // `Starting`), the node's DNS `name`, the client `version`, the `exit` node's address
            // and its `exit_state` (`Online`, `Offline`), and `health` warnings.
            Self::Tailnet => (
                Network,
                Standard,
                Records(&["state", "name", "version", "exit", "exit_state", "health"]),
                false,
                TAILNET,
            ),
            Self::Apps => (Apps, Standard, Records(&["name", "version"]), false, ALL),
            Self::Containers => (
                Containers,
                Personal,
                Records(&[
                    "engine", "name", "image", "state", "health", "restarts", "app",
                ]),
                false,
                LINUX,
            ),
            // Problem services and manager coverage. User units carry their manager identity.
            Self::Services => (
                Services,
                Personal,
                Records(&["name", "state", "restarts", "manager"]),
                false,
                LINUX,
            ),
            Self::Hosts => (
                Router,
                Personal,
                Records(&["name", "address"]),
                false,
                OPENWRT,
            ),
            Self::Routes => (
                Router,
                Personal,
                Records(&["target", "gateway", "interface"]),
                false,
                OPENWRT,
            ),
            Self::Leases => (
                Router,
                Personal,
                Records(&["address", "mac", "hostname"]),
                false,
                OPENWRT,
            ),
            Self::Peers => (
                Router,
                Personal,
                Records(&["interface", "key", "endpoint", "handshake"]),
                false,
                OPENWRT,
            ),
            Self::Firewall => (
                Router,
                Personal,
                Records(&["zone", "input", "output", "forward"]),
                false,
                OPENWRT,
            ),
            Self::Journal | Self::DockerLogs | Self::PodmanLogs => {
                (Logs, Personal, Lines, false, LINUX)
            }
            Self::Logread => (Logs, Personal, Lines, false, OPENWRT),
        };
        Field {
            id: self,
            category,
            class,
            kind,
            history,
            platforms,
        }
    }
}

ids! {
    /// A write capability. Every capability is off until both the device policy and the owner
    /// policy turn it on, and Read Only removes all of them.
    pub enum CapabilityId {
        /// Install a signed agent release ([ADR-012](https://github.com/host39/headquarter/blob/main/docs/adr/012-agent-packaging-signing-and-updates.md)).
        AgentUpdate => "agent.update",
        /// Replace the upstream DNS servers.
        DnsServers => "dns.servers",
        /// Add, change or remove one host entry.
        HostsEntries => "hosts.entries",
        /// Add, change or remove one static route.
        RoutesStatic => "routes.static",
        /// Read the tailnet's device names for the LAN now, on a router with ZTNET's network
        /// component (`ztnet refresh`), instead of at its next interval.
        TailnetRefresh => "tailnet.refresh",
    }
}

impl CapabilityId {
    /// Where the capability exists.
    pub const fn platforms(self) -> &'static [Platform] {
        match self {
            Self::AgentUpdate => ALL,
            Self::DnsServers | Self::HostsEntries | Self::RoutesStatic | Self::TailnetRefresh => {
                OPENWRT
            }
        }
    }

    /// Whether the capability exists on `platform`.
    pub fn supports(self, platform: Platform) -> bool {
        self.platforms().contains(&platform)
    }
}
