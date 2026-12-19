//! The apps file (#39): its format, and what the hub last loaded from it.
//!
//! ```yaml
//! apps:
//!   jellyfin:
//!     name: Jellyfin
//!     description: Films and series for the household.
//!     address: https://media.home.example
//!     icon: jellyfin                # a built-in icon, or an absolute .svg or .png path
//!     access: public                # public, signed-in (default), managers, administrators
//!     health: /health               # a path, or off (default)
//!     new_tab: true                 # default false
//!     logs:
//!       device: 01937c1e-...        # the device id
//!       source: docker              # docker, podman, journal or file
//!       container: jellyfin         # docker and podman; journal takes unit, file takes path
//!       keep_days: 30               # default: the device's retention
//! ```

use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use headquarter_protocol::{Source, logs};
use serde::Deserialize;
use serde_saphyr::{RenderOptions, SnippetMode, Spanned, UserMessageFormatter};
use uuid::Uuid;

use crate::domains::apps::entities::app::{App, AppLogs, Icon, MAX_APPS};
use crate::domains::devices::MAX_LOG_DAYS;
use crate::shared::types::Level;

/// Bytes the file may hold.
const MAX_BYTES: usize = 1024 * 1024;

/// What is wrong with the file, and on which line when that is known.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FileError {
    pub message: String,
    pub line: Option<u64>,
}

impl FileError {
    pub fn new(message: impl Into<String>, line: Option<u64>) -> Self {
        Self {
            message: message.into(),
            line,
        }
    }
}

/// The file the hub reads apps from, when it last loaded it, and its error since then.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct AppFile {
    /// `None` when the hub has no apps file.
    pub path: Option<String>,
    pub loaded: Option<DateTime<Utc>>,
    /// The error of the last read; the hub keeps the last good list meanwhile.
    pub error: Option<FileError>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Document {
    #[serde(default)]
    apps: BTreeMap<String, Spanned<Entry>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    name: String,
    #[serde(default)]
    description: String,
    address: String,
    icon: Option<String>,
    access: Option<String>,
    health: Option<String>,
    #[serde(default)]
    new_tab: bool,
    logs: Option<LogsEntry>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LogsEntry {
    device: String,
    source: String,
    container: Option<String>,
    unit: Option<String>,
    path: Option<String>,
    keep_days: Option<u16>,
}

/// Reads the apps in `text`, sorted by name. An empty file defines no apps.
pub fn parse(text: &str) -> Result<Vec<App>, FileError> {
    if text.len() > MAX_BYTES {
        return Err(FileError::new("The file is larger than 1 MiB.", None));
    }
    if text.trim().is_empty() {
        return Ok(Vec::new());
    }
    let document: Document = serde_saphyr::from_str(text).map_err(|error| {
        let formatter = UserMessageFormatter;
        let mut options = RenderOptions::new(&formatter);
        options.snippets = SnippetMode::Off;
        FileError::new(
            error.render_with_options(options),
            error.location().map(|location| location.line()),
        )
    })?;
    if document.apps.len() > MAX_APPS {
        return Err(FileError::new(
            format!("The file defines more than {MAX_APPS} apps."),
            None,
        ));
    }
    let mut apps = document
        .apps
        .into_iter()
        .map(|(key, entry)| {
            let line = entry.referenced.line();
            build(key, entry.value).map_err(|message| FileError::new(message, Some(line)))
        })
        .collect::<Result<Vec<_>, _>>()?;
    apps.sort_by(|left, right| {
        left.name
            .to_lowercase()
            .cmp(&right.name.to_lowercase())
            .then_with(|| left.key.cmp(&right.key))
    });
    Ok(apps)
}

fn build(key: String, entry: Entry) -> Result<App, String> {
    if !slug(&key) {
        return Err(format!(
            "App key {key} must be 1 to 64 lowercase letters, digits and dashes."
        ));
    }
    let name = entry.name.trim().to_owned();
    if name.is_empty() || name.chars().count() > 64 {
        return Err(format!("{key}: name must be 1 to 64 characters."));
    }
    let description = entry.description.trim().to_owned();
    if description.chars().count() > 500 {
        return Err(format!("{key}: description is at most 500 characters."));
    }
    let address = address(&entry.address).map_err(|error| format!("{key}: {error}"))?;
    let icon = entry
        .icon
        .map(|icon| parse_icon(&icon))
        .transpose()
        .map_err(|error| format!("{key}: {error}"))?;
    let access = match entry.access.as_deref() {
        None => Level::User,
        Some(id) => Level::parse(id).ok_or_else(|| {
            format!(
                "{key}: access must be public, signed-in, managers or administrators, not {id}."
            )
        })?,
    };
    let health = match entry.health.as_deref().map(str::trim) {
        None | Some("off") => None,
        Some(path)
            if path.starts_with('/')
                && path.len() <= 512
                && !path.contains(char::is_whitespace) =>
        {
            Some(path.to_owned())
        }
        Some(path) => {
            return Err(format!(
                "{key}: health must be off or a path starting with /, not {path}."
            ));
        }
    };
    let logs = entry
        .logs
        .map(log_source)
        .transpose()
        .map_err(|error| format!("{key}: logs: {error}"))?;
    Ok(App {
        key,
        name,
        description,
        address,
        icon,
        access,
        health,
        new_tab: entry.new_tab,
        logs,
    })
}

fn slug(value: &str) -> bool {
    (1..=64).contains(&value.len())
        && value
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
}

fn address(value: &str) -> Result<String, String> {
    let url =
        url::Url::parse(value.trim()).map_err(|_| format!("address {value} is not a URL."))?;
    if !matches!(url.scheme(), "http" | "https") || url.host().is_none() {
        return Err(format!("address {value} must be an http or https URL."));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err("address must not hold a user name or password.".to_owned());
    }
    Ok(url.into())
}

fn parse_icon(value: &str) -> Result<Icon, String> {
    let value = value.trim();
    if value.starts_with('/') {
        let lower = value.to_lowercase();
        if !(lower.ends_with(".svg") || lower.ends_with(".png"))
            || value.split('/').any(|part| part == "..")
        {
            return Err(format!(
                "icon {value} must be an absolute path to an .svg or .png file."
            ));
        }
        Ok(Icon::File(value.to_owned()))
    } else if slug(value) {
        Ok(Icon::Builtin(value.to_owned()))
    } else {
        Err(format!(
            "icon {value} must be a built-in icon name or an absolute path to an .svg or .png file."
        ))
    }
}

fn log_source(entry: LogsEntry) -> Result<AppLogs, String> {
    let device = Uuid::parse_str(entry.device.trim())
        .map_err(|_| format!("device {} is not a device id.", entry.device))?;
    let (source, field, name) = match entry.source.as_str() {
        "docker" => (Source::Docker, "container", entry.container.as_ref()),
        "podman" => (Source::Podman, "container", entry.container.as_ref()),
        "journal" => (Source::Journal, "unit", entry.unit.as_ref()),
        "file" => (Source::File, "path", entry.path.as_ref()),
        other => {
            return Err(format!(
                "source must be docker, podman, journal or file, not {other}."
            ));
        }
    };
    let given = [
        ("container", entry.container.is_some()),
        ("unit", entry.unit.is_some()),
        ("path", entry.path.is_some()),
    ];
    if let Some((other, _)) = given.iter().find(|(other, set)| *set && *other != field) {
        return Err(format!("{} takes {field}, not {other}.", entry.source));
    }
    let name = name
        .map(|name| name.trim().to_owned())
        .filter(|name| !name.is_empty() && name.len() <= 256)
        .ok_or_else(|| format!("{} needs {field}.", entry.source))?;
    if source == Source::File {
        logs::pattern(&name).map_err(|error| format!("path {name}: {error}."))?;
    }
    if let Some(days) = entry.keep_days
        && !(1..=MAX_LOG_DAYS).contains(&days)
    {
        return Err(format!("keep_days must be between 1 and {MAX_LOG_DAYS}."));
    }
    Ok(AppLogs {
        device,
        source,
        name,
        keep_days: entry.keep_days,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const DEVICE: &str = "01937c1e-0000-7000-8000-000000000001";

    fn one(entry: &str) -> Result<App, FileError> {
        let text = format!("apps:\n  app:\n{entry}");
        parse(&text).map(|mut apps| apps.remove(0))
    }

    #[test]
    fn reads_a_full_entry() {
        let text = format!(
            "apps:
  jellyfin:
    name: Jellyfin
    description: Films and series.
    address: https://media.home.example
    icon: jellyfin
    access: public
    health: /health
    new_tab: true
    logs:
      device: {DEVICE}
      source: docker
      container: jellyfin
      keep_days: 30
  grafana:
    name: grafana
    address: http://10.0.0.5:3000/
    icon: /etc/headquarter/icons/grafana.SVG
"
        );
        let apps = parse(&text).expect("parsed");
        assert_eq!(apps[0].key, "grafana", "sorted by name, case ignored");
        assert_eq!(apps[0].access, Level::User, "signed-in by default");
        assert_eq!(apps[0].health, None, "off by default");
        assert!(!apps[0].new_tab);
        assert_eq!(
            apps[0].icon,
            Some(Icon::File("/etc/headquarter/icons/grafana.SVG".to_owned()))
        );
        let jellyfin = &apps[1];
        assert_eq!(jellyfin.access, Level::Guest);
        assert_eq!(jellyfin.address, "https://media.home.example/");
        assert_eq!(jellyfin.health.as_deref(), Some("/health"));
        assert_eq!(
            jellyfin.logs,
            Some(AppLogs {
                device: Uuid::parse_str(DEVICE).expect("uuid"),
                source: Source::Docker,
                name: "jellyfin".to_owned(),
                keep_days: Some(30),
            })
        );
    }

    #[test]
    fn an_empty_file_has_no_apps() {
        assert_eq!(parse("  \n"), Ok(Vec::new()));
        assert_eq!(parse("apps: {}\n"), Ok(Vec::new()));
    }

    #[test]
    fn syntax_errors_carry_their_line() {
        let error = parse("apps:\n  a:\n    name: A\n    address: [\n").expect_err("broken");
        assert!(error.line.is_some(), "{error:?}");
        let error = parse("apps:\n  a:\n    name: A\n    adress: http://a\n").expect_err("typo");
        assert_eq!(error.line, Some(4), "{error:?}");
        assert!(error.message.contains("adress"), "{}", error.message);
    }

    #[test]
    fn rule_errors_carry_the_apps_line() {
        let error = parse("apps:\n  ok:\n    name: A\n    address: http://a\n  bad:\n    name: B\n    address: http://b\n    access: everyone\n")
            .expect_err("bad access");
        assert_eq!(error.line, Some(6), "{error:?}");
        assert!(
            error.message.starts_with("bad: access"),
            "{}",
            error.message
        );
    }

    #[test]
    fn refuses_bad_values() {
        let bad = [
            "    name: A\n    address: ftp://a\n",
            "    name: A\n    address: https://user:secret@a\n",
            "    name: ''\n    address: http://a\n",
            "    name: A\n    address: http://a\n    icon: <svg/>\n",
            "    name: A\n    address: http://a\n    icon: /etc/../icon.svg\n",
            "    name: A\n    address: http://a\n    icon: /etc/icon.gif\n",
            "    name: A\n    address: http://a\n    health: health\n",
            "    name: A\n    address: http://a\n    logs:\n      device: nas\n      source: docker\n      container: a\n",
            "    name: A\n    address: http://a\n    logs:\n      device: 01937c1e-0000-7000-8000-000000000001\n      source: docker\n      unit: a\n",
            "    name: A\n    address: http://a\n    logs:\n      device: 01937c1e-0000-7000-8000-000000000001\n      source: journal\n",
            "    name: A\n    address: http://a\n    logs:\n      device: 01937c1e-0000-7000-8000-000000000001\n      source: file\n      path: var/log/a.log\n",
            "    name: A\n    address: http://a\n    logs:\n      device: 01937c1e-0000-7000-8000-000000000001\n      source: docker\n      container: a\n      keep_days: 0\n",
        ];
        for entry in bad {
            assert!(one(entry).is_err(), "{entry}");
        }
        assert!(parse("apps:\n  Bad_Key:\n    name: A\n    address: http://a\n").is_err());
        assert_eq!(
            one("    name: A\n    address: http://a\n    health: off\n")
                .expect("off")
                .health,
            None
        );
    }

    #[test]
    fn duplicate_keys_are_errors() {
        let error =
            parse("apps:\n  a:\n    name: A\n    address: http://a\n  a:\n    name: B\n    address: http://b\n")
                .expect_err("duplicate");
        assert_eq!(error.line, Some(5), "{error:?}");
    }
}
