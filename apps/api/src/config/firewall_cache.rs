use std::fmt;
use std::path::{Component, PathBuf};

use headquarter_database::{Env, EnvParser};
use url::{Host, Url};

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub enum FirewallCacheConfig {
    #[default]
    Memory,
    /// `None` serves uncached live reads and reports an unavailable cache.
    Valkey(Option<FirewallValkeyUrl>),
}

impl FirewallCacheConfig {
    pub(super) fn parse(env: &Env, parser: &mut EnvParser<'_>) -> Self {
        match env.get("FIREWALL_CACHE_BACKEND") {
            None | Some("memory") => Self::Memory,
            Some("valkey") => Self::Valkey(
                env.as_ref()
                    .get("FIREWALL_VALKEY_URL")
                    .and_then(|value| FirewallValkeyUrl::parse(value)),
            ),
            Some(_) => {
                parser.reject("FIREWALL_CACHE_BACKEND");
                Self::Memory
            }
        }
    }
}

/// A credential-bearing connection URL for dedicated Valkey on a private network.
#[derive(Clone, Eq, PartialEq)]
pub struct FirewallValkeyUrl(Url);

impl FirewallValkeyUrl {
    pub(crate) fn parse(value: &str) -> Option<Self> {
        let endpoint = value.strip_prefix("redis://")?;
        if value.contains(['\\', '?', '#'])
            || value
                .chars()
                .any(|ch| ch.is_control() || ch.is_whitespace())
        {
            return None;
        }

        // Check the raw authority and path before URL parsing can normalize them.
        let (authority, path) = endpoint.split_once('/').unwrap_or((endpoint, ""));
        let (credentials, host_port) = authority.split_once('@')?;
        let password = credentials.strip_prefix("headquarter:")?;
        if !matches!(path, "" | "0")
            || host_port.contains('@')
            || host_port.ends_with(':')
            || !valid_password(password)
        {
            return None;
        }

        let url = Url::parse(value).ok()?;
        if url.port() == Some(0) {
            return None;
        }
        match url.host()? {
            Host::Domain(host) if !valid_hostname(host) => None,
            _ => Some(Self(url)),
        }
    }

    /// Returns the canonical URL, including credentials. Pass it only to the client.
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

impl fmt::Debug for FirewallValkeyUrl {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("FirewallValkeyUrl([redacted])")
    }
}

fn valid_hostname(host: &str) -> bool {
    host.strip_suffix('.')
        .unwrap_or(host)
        .split('.')
        .all(|label| {
            !label.is_empty()
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        })
}

fn valid_password(password: &str) -> bool {
    let mut decoded = Vec::new();
    let mut bytes = password.bytes();
    while let Some(byte) = bytes.next() {
        if byte == b'%' {
            let Some(high) = bytes.next().and_then(|byte| char::from(byte).to_digit(16)) else {
                return false;
            };
            let Some(low) = bytes.next().and_then(|byte| char::from(byte).to_digit(16)) else {
                return false;
            };
            decoded.push(((high << 4) | low) as u8);
        } else {
            decoded.push(byte);
        }
    }
    std::str::from_utf8(&decoded)
        .is_ok_and(|value| !value.is_empty() && !value.chars().any(char::is_control))
}

/// A standalone Hub, a Hub holding the enrolled polls, or a read-only firewall worker.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub enum FirewallWorker {
    #[default]
    Standalone,
    Owner(PathBuf),
    Forwarder(PathBuf),
}

impl FirewallWorker {
    pub(super) fn parse(env: &Env, parser: &mut EnvParser<'_>) -> Self {
        let role = env.get("FIREWALL_WORKER_ROLE");
        let socket = env.get("FIREWALL_WORKER_SOCKET");
        match (role, socket) {
            (None | Some("standalone"), None) => Self::Standalone,
            (Some("owner" | "forwarder"), Some(socket))
                if cfg!(target_os = "linux") && valid_worker_socket(socket) =>
            {
                if role == Some("owner") {
                    Self::Owner(socket.into())
                } else {
                    Self::Forwarder(socket.into())
                }
            }
            (Some("owner" | "forwarder"), _) if cfg!(target_os = "linux") => {
                parser.reject("FIREWALL_WORKER_SOCKET");
                Self::Standalone
            }
            _ => {
                parser.reject("FIREWALL_WORKER_ROLE");
                Self::Standalone
            }
        }
    }

    pub fn is_forwarder(&self) -> bool {
        matches!(self, Self::Forwarder(_))
    }
}

fn valid_worker_socket(socket: &str) -> bool {
    let path = std::path::Path::new(socket);
    path.is_absolute()
        && !socket.chars().any(char::is_control)
        && socket.rsplit_once('/').is_some_and(|(directory, name)| {
            !directory.is_empty() && !name.is_empty() && name != "." && name != ".."
        })
        && path
            .components()
            .all(|component| matches!(component, Component::RootDir | Component::Normal(_)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_the_dedicated_user_and_database() {
        for value in [
            "redis://headquarter:sample%40pass@firewall-cache",
            "redis://headquarter:sample%40pass@firewall-cache:6379/",
            "redis://headquarter:sample%40pass@[::1]:6379/0",
        ] {
            let url = FirewallValkeyUrl::parse(value).expect("valid URL");
            assert_eq!(url.as_str(), value);
            let config = FirewallCacheConfig::Valkey(Some(url));
            assert_eq!(
                format!("{config:?}"),
                "Valkey(Some(FirewallValkeyUrl([redacted])))"
            );
        }
    }

    #[test]
    fn rejects_urls_outside_the_private_valkey_contract() {
        for value in [
            "rediss://headquarter:pass@cache",
            "redis://cache",
            "redis://default:pass@cache",
            "redis://headquarter:@cache",
            "redis://headquarter:pass@",
            "redis://headquarter:pass@cache:",
            "redis://headquarter:pass@cache:0",
            "redis://headquarter:pass@cache:65536",
            "redis://headquarter:pass@cache:abc",
            "redis://headquarter:pass@cache/1",
            "redis://headquarter:pass@cache/path/../0",
            "redis://headquarter:pass@cache/0?",
            "redis://headquarter:pass@cache#",
            "redis://headquarter:pass@cache\\",
            "redis://headquarter:pass@cache\n",
            "redis://headquarter:pass@ca\tche",
            "redis://headquarter:pass@private@cache",
            "redis://headquarter:pass@cache%2F10",
            "redis://headquarter:bad%escape@cache",
            "redis://headquarter:%FF@cache",
        ] {
            assert!(FirewallValkeyUrl::parse(value).is_none(), "{value:?}");
        }
    }
}
