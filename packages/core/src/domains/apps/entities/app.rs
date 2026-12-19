//! One app as the apps file defines it (#35, #39, #46).

use headquarter_protocol::Source;
use uuid::Uuid;

use crate::domains::devices::LogKey;
use crate::domains::logs::LogMatch;
use crate::shared::types::{Caller, Level};

/// Apps one file may define.
pub const MAX_APPS: usize = 500;

/// An app's icon: a built-in icon the clients draw, or an SVG or PNG file on the hub, which the
/// API serves. Never raw markup from the file.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Icon {
    Builtin(String),
    /// An absolute path to an `.svg` or `.png` file.
    File(String),
}

/// Where an app's own logs come from and how long they stay (#46). The device's owner still
/// decides whether the source is shared (ADR-010); this only names the app's lines.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AppLogs {
    pub device: Uuid,
    /// Docker, Podman, the journal or a file.
    pub source: Source,
    /// The container, the systemd unit, or the file pattern as added on the device.
    pub name: String,
    /// Days the app's lines stay; `None` for the device's retention.
    pub keep_days: Option<u16>,
}

impl AppLogs {
    /// The stored lines that are the app's.
    pub fn lines(&self) -> LogMatch {
        match self.source {
            Source::File => LogKey::Path(self.name.clone()).into(),
            source => LogMatch {
                key: LogKey::Source(source),
                name: Some(self.name.clone()),
            },
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct App {
    /// The app's key in the file: lowercase letters, digits and `-`. Pins, the Activity log and
    /// the API use it.
    pub key: String,
    pub name: String,
    pub description: String,
    /// An `http` or `https` URL without credentials.
    pub address: String,
    pub icon: Option<Icon>,
    /// Who sees the app: this level and the ones above it.
    pub access: Level,
    /// The path the hub checks, or `None` when the check is off.
    pub health: Option<String>,
    pub new_tab: bool,
    pub logs: Option<AppLogs>,
}

impl App {
    pub fn visible_to(&self, caller: &Caller) -> bool {
        caller.reaches(self.access)
    }

    /// The URL the hub checks: the address with the health path in place of its own path.
    pub fn health_url(&self) -> Option<String> {
        let path = self.health.as_ref()?;
        let mut url = url::Url::parse(&self.address).ok()?;
        let (path, query) = path
            .split_once('?')
            .map_or((path.as_str(), None), |(path, query)| (path, Some(query)));
        url.set_path(path);
        url.set_query(query);
        url.set_fragment(None);
        Some(url.into())
    }

    /// Health details, the access level, the health check, the log source and the device: for
    /// administrators. Everyone who sees an app sees its name, description, address, icon,
    /// status and how it opens.
    pub fn details_visible_to(caller: &Caller) -> bool {
        caller.reaches(Level::Administrator)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn app(access: Level) -> App {
        App {
            key: "jellyfin".to_owned(),
            name: "Jellyfin".to_owned(),
            description: String::new(),
            address: "https://media.home.example/web/".to_owned(),
            icon: None,
            access,
            health: Some("/health?full=1".to_owned()),
            new_tab: false,
            logs: None,
        }
    }

    #[test]
    fn each_level_sees_its_apps_and_those_below() {
        let manager = Caller::Account {
            id: Uuid::nil(),
            level: Level::Manager,
        };
        assert!(app(Level::Guest).visible_to(&Caller::Guest));
        assert!(!app(Level::User).visible_to(&Caller::Guest));
        assert!(app(Level::Manager).visible_to(&manager));
        assert!(!app(Level::Administrator).visible_to(&manager));
    }

    #[test]
    fn the_health_path_replaces_the_address_path() {
        assert_eq!(
            app(Level::User).health_url().as_deref(),
            Some("https://media.home.example/health?full=1")
        );
    }

    #[test]
    fn app_lines_name_the_container_or_the_file_pattern() {
        let logs = AppLogs {
            device: Uuid::nil(),
            source: Source::Docker,
            name: "jellyfin".to_owned(),
            keep_days: None,
        };
        assert_eq!(logs.lines().name.as_deref(), Some("jellyfin"));
        let file = AppLogs {
            source: Source::File,
            name: "/var/log/app/*.log".to_owned(),
            ..logs
        };
        assert_eq!(
            file.lines(),
            LogKey::Path("/var/log/app/*.log".to_owned()).into()
        );
    }
}
