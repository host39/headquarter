//! Log lines from the agent to the hub (#36), their levels and sources, and the path patterns of
//! log files an administrator adds ([ADR-010], "Log Sources").
//!
//! A line travels only from a source the effective policy shares: a `logs.*` field, or a file
//! whose resolved path matches a pattern both policies list. Lines below the source's minimum
//! level are never read off the device.
//!
//! [ADR-010]: https://github.com/host39/headquarter/blob/main/docs/adr/010-consent-and-permission-model.md

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::FieldId;
use crate::error::Invalid;
use crate::ids::ids;
use crate::limits::{LINE_BYTES, LINE_EXTRAS, LOG_LINES, PATH_BYTES};
use crate::value::text;

ids! {
    /// The severity of a line, lowest first. As a minimum, `debug` means All Levels.
    pub enum Level {
        Debug => "debug",
        Info => "info",
        Warning => "warning",
        Error => "error",
    }
}

impl Default for Level {
    /// Info And Above: what a source starts with.
    fn default() -> Self {
        Self::Info
    }
}

impl Level {
    /// The level of a syslog priority (0 emergency to 7 debug).
    pub const fn syslog(priority: u8) -> Self {
        match priority {
            0..=3 => Self::Error,
            4 => Self::Warning,
            5 | 6 => Self::Info,
            _ => Self::Debug,
        }
    }

    /// The highest syslog priority at or above this level, for sources that filter by priority.
    pub const fn priority(self) -> u8 {
        match self {
            Self::Debug => 7,
            Self::Info => 6,
            Self::Warning => 4,
            Self::Error => 3,
        }
    }
}

ids! {
    /// Where a line comes from.
    pub enum Source {
        Journal => "journal",
        Docker => "docker",
        Podman => "podman",
        Logread => "logread",
        /// A file at a path an administrator added.
        File => "file",
    }
}

impl Source {
    /// The catalog field that shares this source; `None` for files, which each path shares.
    pub const fn field(self) -> Option<FieldId> {
        match self {
            Self::Journal => Some(FieldId::Journal),
            Self::Docker => Some(FieldId::DockerLogs),
            Self::Podman => Some(FieldId::PodmanLogs),
            Self::Logread => Some(FieldId::Logread),
            Self::File => None,
        }
    }

    /// The source a log field shares.
    pub const fn of(field: FieldId) -> Option<Self> {
        match field {
            FieldId::Journal => Some(Self::Journal),
            FieldId::DockerLogs => Some(Self::Docker),
            FieldId::PodmanLogs => Some(Self::Podman),
            FieldId::Logread => Some(Self::Logread),
            _ => None,
        }
    }
}

/// One log line.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Line {
    /// Agent clock in Unix milliseconds.
    pub time: u64,
    pub level: Level,
    pub source: Source,
    /// The journal unit or syslog identifier, the container name, the logread program, or the
    /// file's resolved path.
    pub name: String,
    /// For a file: the pattern of the policy that admitted it, so the hub applies that path's
    /// settings.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// The message, at most [`LINE_BYTES`]; the agent cuts longer ones.
    pub message: String,
    /// Extra fields the source gives, such as `pid` or `app` (the container's `headquarter.app`
    /// label), at most [`LINE_EXTRAS`].
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extra: BTreeMap<String, String>,
}

/// Agent to hub: a batch of lines, oldest first.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Logs {
    pub lines: Vec<Line>,
    /// Lines the agent dropped since its last batch because its buffer was full (#52).
    #[serde(default)]
    pub dropped: u64,
    pub sent: u64,
}

impl Logs {
    /// Checks sizes and shapes. The hub then drops lines outside the effective policy.
    pub fn validate(&self) -> Result<(), Invalid> {
        if self.lines.len() > LOG_LINES {
            return Err(Invalid::TooMany("lines"));
        }
        self.lines.iter().try_for_each(Line::validate)
    }
}

impl Line {
    /// Checks one line's sizes and shapes.
    pub fn validate(&self) -> Result<(), Invalid> {
        text(&self.name, "name")?;
        if self.message.len() > LINE_BYTES {
            return Err(Invalid::Range("message"));
        }
        match (&self.path, self.source) {
            (Some(path), Source::File) => pattern(path)?,
            (None, Source::File) | (Some(_), _) => return Err(Invalid::Text("path")),
            (None, _) => {}
        }
        if self.extra.len() > LINE_EXTRAS {
            return Err(Invalid::TooMany("extra"));
        }
        self.extra.iter().try_for_each(|(key, value)| {
            if !key.starts_with(|first: char| first.is_ascii_lowercase())
                || key.len() > 32
                || !key
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte == b'_')
                || RESERVED.contains(&key.as_str())
            {
                return Err(Invalid::Text("extra"));
            }
            text(value, "extra")
        })
    }

    /// Cuts `message` to [`LINE_BYTES`] at a character boundary and drops control characters
    /// other than tabs, so any line a source gives fits the protocol.
    pub fn clean(message: &str) -> String {
        let mut clean = String::with_capacity(message.len().min(LINE_BYTES));
        for character in message.trim_end().chars() {
            let character = if character == '\t' { ' ' } else { character };
            if character.is_control() {
                continue;
            }
            if clean.len() + character.len_utf8() > LINE_BYTES {
                break;
            }
            clean.push(character);
        }
        clean
    }
}

/// Field names the hub stores itself; an extra field may not use them.
const RESERVED: &[&str] = &[
    "time", "level", "source", "name", "path", "message", "device", "msg", "stream",
];

/// Checks a log file pattern: an absolute path of at most [`PATH_BYTES`] without `.` or `..`
/// components, empty components or control characters. `*` matches within one component and `?`
/// one character, so `/var/log/nginx/*.log` lists nginx's logs and nothing outside the folder.
pub fn pattern(pattern: &str) -> Result<(), Invalid> {
    let valid = pattern.len() <= PATH_BYTES
        && pattern.len() > 1
        && pattern.starts_with('/')
        && !pattern.ends_with('/')
        && !pattern.chars().any(char::is_control)
        && pattern[1..]
            .split('/')
            .all(|part| !part.is_empty() && part != "." && part != "..");
    if valid { Ok(()) } else { Err(Invalid::Path) }
}

/// Whether `path` matches `pattern` component by component: `*` matches any run of characters
/// within a component, `?` one character, everything else itself. Matching `pattern` against
/// another pattern tells whether every path the second names is inside the first.
pub fn matches(pattern: &str, path: &str) -> bool {
    let patterns: Vec<&str> = pattern.split('/').collect();
    let parts: Vec<&str> = path.split('/').collect();
    patterns.len() == parts.len()
        && patterns
            .iter()
            .zip(&parts)
            .all(|(pattern, part)| component(pattern.as_bytes(), part.as_bytes()))
}

/// Wildcard match of one component, iterative with one backtrack point.
fn component(pattern: &[u8], text: &[u8]) -> bool {
    let (mut p, mut t) = (0, 0);
    let mut star: Option<(usize, usize)> = None;
    while t < text.len() {
        match pattern.get(p) {
            Some(b'*') => {
                star = Some((p, t));
                p += 1;
            }
            Some(&byte) if byte == b'?' || byte == text[t] => {
                p += 1;
                t += 1;
            }
            _ => match star {
                Some((star_p, star_t)) => {
                    p = star_p + 1;
                    t = star_t + 1;
                    star = Some((star_p, star_t + 1));
                }
                None => return false,
            },
        }
    }
    pattern[p..].iter().all(|&byte| byte == b'*')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wildcards_stay_within_one_component() {
        assert!(matches("/var/log/nginx/*.log", "/var/log/nginx/access.log"));
        assert!(matches("/var/log/*/*.log", "/var/log/nginx/error.log"));
        assert!(matches("/var/log/app?.log", "/var/log/app1.log"));
        assert!(!matches("/var/log/nginx/*.log", "/var/log/nginx/old/a.log"));
        assert!(!matches("/var/log/nginx/*.log", "/etc/shadow"));
        assert!(!matches("/var/log/*.log", "/var/log/a.log.1"));
        assert!(matches("/var/log/*", "/var/log/*.log"));
        assert!(!matches("/var/log/*.log", "/var/log/*"));
    }

    #[test]
    fn patterns_are_absolute_and_plain() {
        assert!(pattern("/var/log/syslog").is_ok());
        assert!(pattern("/var/log/nginx/*.log").is_ok());
        for bad in [
            "var/log",
            "/",
            "/var/log/",
            "/var/../etc/shadow",
            "/var/./log",
            "/var//log",
            "/var/log/\n",
        ] {
            assert_eq!(pattern(bad), Err(Invalid::Path), "{bad:?}");
        }
    }

    #[test]
    fn messages_are_cut_and_cleaned() {
        assert_eq!(Line::clean("a\tb\u{7}c  \n"), "a bc");
        let long = "é".repeat(LINE_BYTES);
        let cut = Line::clean(&long);
        assert!(cut.len() <= LINE_BYTES && cut.len() > LINE_BYTES - 2);
    }

    #[test]
    fn syslog_priorities_map_to_levels() {
        assert_eq!(Level::syslog(3), Level::Error);
        assert_eq!(Level::syslog(4), Level::Warning);
        assert_eq!(Level::syslog(6), Level::Info);
        assert_eq!(Level::syslog(7), Level::Debug);
        for level in Level::ALL {
            assert_eq!(Level::syslog(level.priority()), *level);
        }
    }
}
