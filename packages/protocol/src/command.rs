//! Typed command arguments, one type per [`CapabilityId`], and their validation. The hub builds a
//! [`Command`](crate::Command) from an [`Action`]; the agent reads the action back with
//! [`Command::action`](crate::Command::action) and refuses what it cannot run.

use std::fmt;
use std::net::IpAddr;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::CapabilityId;
use crate::error::Invalid;
use crate::value::version;

/// A command's capability with its arguments.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Action {
    AgentUpdate(Update),
    DnsServers(DnsServers),
    HostsEntries(HostChange),
    RoutesStatic(RouteChange),
    TailnetRefresh(Refresh),
}

/// Arguments of `agent.update`. The agent installs the release only when the signed manifest it
/// fetches names this version.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Update {
    pub version: String,
}

/// Arguments of `dns.servers`: the new upstream servers. An empty list goes back to the servers
/// the uplink provides.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsServers {
    pub servers: Vec<IpAddr>,
}

/// Most upstream DNS servers in one `dns.servers` command.
pub const MAX_DNS_SERVERS: usize = 8;

/// Arguments of `hosts.entries`: one change to one host entry.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum HostChange {
    /// Adds the entry, or changes the address of an entry with this name.
    Put {
        name: String,
        address: IpAddr,
    },
    Remove {
        name: String,
    },
}

/// Arguments of `routes.static`: one change to one static route.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum RouteChange {
    /// Adds the route, or changes the route to this target.
    Put {
        target: Network,
        gateway: IpAddr,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        interface: Option<String>,
    },
    Remove {
        target: Network,
    },
}

/// Arguments of `tailnet.refresh`: none, an empty object.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Refresh {}

/// An IP network in CIDR notation (`192.168.10.0/24`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Network {
    pub address: IpAddr,
    pub prefix: u8,
}

impl Action {
    /// The capability this action needs.
    pub const fn capability(&self) -> CapabilityId {
        match self {
            Self::AgentUpdate(_) => CapabilityId::AgentUpdate,
            Self::DnsServers(_) => CapabilityId::DnsServers,
            Self::HostsEntries(_) => CapabilityId::HostsEntries,
            Self::RoutesStatic(_) => CapabilityId::RoutesStatic,
            Self::TailnetRefresh(_) => CapabilityId::TailnetRefresh,
        }
    }

    /// The arguments as JSON.
    pub fn arguments(&self) -> serde_json::Value {
        let arguments = match self {
            Self::AgentUpdate(update) => serde_json::to_value(update),
            Self::DnsServers(dns) => serde_json::to_value(dns),
            Self::HostsEntries(change) => serde_json::to_value(change),
            Self::RoutesStatic(change) => serde_json::to_value(change),
            Self::TailnetRefresh(refresh) => serde_json::to_value(refresh),
        };
        // These types only hold strings, numbers and addresses, which always serialize.
        arguments.expect("command arguments serialize to JSON")
    }

    /// Reads the arguments of `capability` and validates them.
    pub fn parse(
        capability: CapabilityId,
        arguments: serde_json::Value,
    ) -> Result<Self, ArgumentError> {
        let action = match capability {
            CapabilityId::AgentUpdate => Self::AgentUpdate(serde_json::from_value(arguments)?),
            CapabilityId::DnsServers => Self::DnsServers(serde_json::from_value(arguments)?),
            CapabilityId::HostsEntries => Self::HostsEntries(serde_json::from_value(arguments)?),
            CapabilityId::RoutesStatic => Self::RoutesStatic(serde_json::from_value(arguments)?),
            CapabilityId::TailnetRefresh => {
                Self::TailnetRefresh(serde_json::from_value(arguments)?)
            }
        };
        action.validate()?;
        Ok(action)
    }

    /// Checks the arguments beyond their types.
    pub fn validate(&self) -> Result<(), Invalid> {
        match self {
            Self::AgentUpdate(update) => version(&update.version, "version"),
            Self::DnsServers(dns) if dns.servers.len() > MAX_DNS_SERVERS => {
                Err(Invalid::TooMany("servers"))
            }
            Self::DnsServers(_) => Ok(()),
            Self::HostsEntries(HostChange::Put { name, .. } | HostChange::Remove { name }) => {
                hostname(name)
            }
            Self::RoutesStatic(RouteChange::Put {
                target,
                gateway,
                interface,
            }) => {
                if target.address.is_ipv4() != gateway.is_ipv4() {
                    return Err(Invalid::Family("gateway"));
                }
                interface.as_deref().map_or(Ok(()), interface_name)
            }
            Self::RoutesStatic(RouteChange::Remove { .. }) | Self::TailnetRefresh(_) => Ok(()),
        }
    }
}

/// Why command arguments were not accepted.
#[derive(Debug, thiserror::Error)]
pub enum ArgumentError {
    #[error("arguments do not match the capability: {0}")]
    Shape(#[from] serde_json::Error),
    #[error(transparent)]
    Invalid(#[from] Invalid),
}

/// A DNS host name: 1 to 253 bytes of dot-separated labels of 1 to 63 letters, digits and
/// hyphens, no label starting or ending with a hyphen.
fn hostname(name: &str) -> Result<(), Invalid> {
    let label = |label: &str| {
        (1..=63).contains(&label.len())
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
    };
    if name.len() <= 253 && name.split('.').all(label) {
        Ok(())
    } else {
        Err(Invalid::Hostname("name"))
    }
}

/// A Linux interface name: 1 to 15 bytes of letters, digits, `.`, `_` and `-`.
fn interface_name(name: &str) -> Result<(), Invalid> {
    let valid = (1..=15).contains(&name.len())
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'));
    if valid {
        Ok(())
    } else {
        Err(Invalid::Interface("interface"))
    }
}

impl fmt::Display for Network {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}/{}", self.address, self.prefix)
    }
}

impl FromStr for Network {
    type Err = Invalid;

    fn from_str(text: &str) -> Result<Self, Invalid> {
        let invalid = || Invalid::Range("target");
        let (address, prefix) = text.split_once('/').ok_or_else(invalid)?;
        let address: IpAddr = address.parse().map_err(|_| invalid())?;
        let prefix: u8 = prefix.parse().map_err(|_| invalid())?;
        let bits = if address.is_ipv4() { 32 } else { 128 };
        if prefix > bits {
            return Err(invalid());
        }
        Ok(Self { address, prefix })
    }
}

impl Serialize for Network {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for Network {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer)?
            .parse()
            .map_err(serde::de::Error::custom)
    }
}
