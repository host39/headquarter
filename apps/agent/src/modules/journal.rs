//! The systemd journal (`logs.journal`, #36) through `journalctl --output=json`, filtered by
//! priority on the device so lines below the owner's minimum level are never read. The position
//! is the cursor of the last entry, kept in memory: after a restart the journal starts again at
//! its end, so no line is sent twice.
//!
//! The agent's user reads the system journal only as a member of `systemd-journal` (or `adm`);
//! the Debian package adds it (see the agent README, "Logs").

use std::path::{Path, PathBuf};

use headquarter_protocol::limits::LOG_LINES;
use headquarter_protocol::{FieldId, Level, Line, Platform, Policy, Source};
use serde_json::Value;

use crate::modules::Tail;
use crate::process;
use crate::system::{clean, now};

/// Where `journalctl` is looked for under the root.
const PROGRAMS: &[&str] = &["usr/bin/journalctl", "bin/journalctl"];

/// Where the next read starts.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Position {
    /// Shared since this Unix second, nothing read yet.
    Since(u64),
    /// After the entry with this cursor.
    After(String),
}

pub struct Journal {
    program: Option<PathBuf>,
    position: Option<Position>,
    failing: bool,
}

impl Journal {
    /// Reads with the `journalctl` found under `root` (normally `/`), if any.
    pub fn find(root: &Path) -> Self {
        let program = PROGRAMS
            .iter()
            .map(|program| root.join(program))
            .find(|program| program.is_file());
        Self::new(program)
    }

    pub fn new(program: Option<PathBuf>) -> Self {
        Self {
            program,
            position: None,
            failing: false,
        }
    }

    /// The arguments of the next read, or `None` when the source has just been shared and starts
    /// at its end.
    fn arguments(&mut self, minimum: Level) -> Option<Vec<String>> {
        let position = match &self.position {
            None => {
                self.position = Some(Position::Since(now() / 1000));
                return None;
            }
            Some(Position::Since(seconds)) => format!("--since=@{seconds}"),
            Some(Position::After(cursor)) => format!("--after-cursor={cursor}"),
        };
        Some(vec![
            "--output=json".to_owned(),
            "--no-pager".to_owned(),
            "--quiet".to_owned(),
            format!("--priority=0..{}", minimum.priority()),
            format!("--lines={LOG_LINES}"),
            position,
        ])
    }

    /// Lines of `journalctl`'s JSON output, oldest first; moves the position past the last entry.
    fn parse(&mut self, output: &str, lines: &mut Vec<Line>) {
        for entry in output.lines() {
            let Ok(Value::Object(entry)) = serde_json::from_str::<Value>(entry) else {
                continue;
            };
            if let Some(cursor) = entry.get("__CURSOR").and_then(Value::as_str) {
                self.position = Some(Position::After(cursor.to_owned()));
            }
            let text = |key: &str| entry.get(key).and_then(Value::as_str).and_then(clean);
            let Some(message) = entry.get("MESSAGE").and_then(message) else {
                continue;
            };
            let message = Line::clean(&message);
            if message.is_empty() {
                continue;
            }
            let time = text("__REALTIME_TIMESTAMP")
                .and_then(|micros| micros.parse::<u64>().ok())
                .map_or_else(now, |micros| micros / 1000);
            let level = text("PRIORITY")
                .and_then(|priority| priority.parse::<u8>().ok())
                .map_or(Level::Info, Level::syslog);
            let unit = text("_SYSTEMD_UNIT");
            let name = text("SYSLOG_IDENTIFIER")
                .or_else(|| text("_COMM"))
                .or_else(|| unit.clone())
                .unwrap_or_else(|| "journal".to_owned());
            let mut extra = std::collections::BTreeMap::new();
            if let Some(pid) = text("_PID") {
                extra.insert("pid".to_owned(), pid);
            }
            if let Some(unit) = unit {
                extra.insert("unit".to_owned(), unit);
            }
            lines.push(Line {
                time,
                level,
                source: Source::Journal,
                name,
                path: None,
                message,
                extra,
            });
        }
    }
}

/// A journal message: text, or bytes as an array of numbers when it is not valid UTF-8.
fn message(value: &Value) -> Option<String> {
    match value {
        Value::String(text) => Some(text.clone()),
        Value::Array(bytes) => {
            let bytes: Vec<u8> = bytes
                .iter()
                .filter_map(|byte| byte.as_u64().and_then(|byte| u8::try_from(byte).ok()))
                .collect();
            Some(String::from_utf8_lossy(&bytes).into_owned())
        }
        _ => None,
    }
}

impl Tail for Journal {
    fn fields(&self, _platform: Platform) -> Vec<FieldId> {
        vec![FieldId::Journal]
    }

    fn unavailable(&self, _platform: Platform) -> Vec<FieldId> {
        if self.program.is_none() {
            vec![FieldId::Journal]
        } else {
            Vec::new()
        }
    }

    fn read(&mut self, policy: &Policy, lines: &mut Vec<Line>) {
        if !policy.fields.contains(&FieldId::Journal) {
            self.position = None;
            return;
        }
        let Some(program) = self.program.clone() else {
            return;
        };
        let Some(arguments) = self.arguments(policy.level(FieldId::Journal)) else {
            return;
        };
        let arguments: Vec<&str> = arguments.iter().map(String::as_str).collect();
        match process::run(&program.to_string_lossy(), &arguments, process::TIMEOUT) {
            Ok(output) => {
                self.failing = false;
                self.parse(&output, lines);
            }
            Err(error) => {
                if !self.failing {
                    tracing::warn!(error = %error, "agent.logs.journal-unreadable");
                }
                self.failing = true;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    use uuid::Uuid;

    use super::*;

    /// A fake `journalctl` that records its arguments in `args` beside it and prints `output`.
    fn fake(output: &str) -> PathBuf {
        let directory = std::env::temp_dir().join(format!("hq-journal-{}", Uuid::now_v7()));
        fs::create_dir_all(&directory).expect("directory");
        let output_file = directory.join("output");
        fs::write(&output_file, output).expect("output");
        let program = directory.join("journalctl");
        fs::write(
            &program,
            format!(
                "#!/bin/sh\necho \"$@\" > {}\ncat {}\n",
                directory.join("args").display(),
                output_file.display()
            ),
        )
        .expect("script");
        fs::set_permissions(&program, fs::Permissions::from_mode(0o755)).expect("mode");
        program
    }

    fn shared(minimum: Level) -> Policy {
        Policy {
            fields: [FieldId::Journal].into(),
            levels: BTreeMap::from([(FieldId::Journal, minimum)]),
            ..Policy::default()
        }
    }

    #[test]
    fn starts_at_the_end_and_follows_the_cursor() {
        let program = fake(concat!(
            r#"{"__CURSOR":"s=1","__REALTIME_TIMESTAMP":"1766145600000000","PRIORITY":"3","SYSLOG_IDENTIFIER":"sshd","_PID":"42","_SYSTEMD_UNIT":"ssh.service","MESSAGE":"Failed password"}"#,
            "\n",
            r#"{"__CURSOR":"s=2","PRIORITY":"6","_COMM":"cron","MESSAGE":[104,105,255]}"#,
            "\n",
            r#"{"__CURSOR":"s=3","MESSAGE":"   "}"#,
            "\nnot json\n",
        ));
        let mut journal = Journal::new(Some(program.clone()));
        assert!(journal.unavailable(Platform::Linux).is_empty());
        let mut lines = Vec::new();
        journal.read(&shared(Level::Warning), &mut lines);
        assert!(lines.is_empty(), "the first read only marks the end");
        journal.read(&shared(Level::Warning), &mut lines);
        let args = fs::read_to_string(program.with_file_name("args")).expect("args");
        assert!(
            args.contains("--priority=0..4") && args.contains("--since=@"),
            "{args}"
        );
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0].time, 1_766_145_600_000);
        assert_eq!(lines[0].level, Level::Error);
        assert_eq!(lines[0].name, "sshd");
        assert_eq!(lines[0].extra["pid"], "42");
        assert_eq!(lines[0].extra["unit"], "ssh.service");
        assert_eq!(
            (lines[1].name.as_str(), lines[1].message.as_str()),
            ("cron", "hi\u{fffd}")
        );

        journal.read(&shared(Level::Warning), &mut lines);
        let args = fs::read_to_string(program.with_file_name("args")).expect("args");
        assert!(args.contains("--after-cursor=s=3"), "{args}");

        // Turned off and on again: back to the end.
        journal.read(&Policy::default(), &mut lines);
        let mut again = Vec::new();
        journal.read(&shared(Level::Info), &mut again);
        assert!(again.is_empty());
    }

    #[test]
    fn without_journalctl_the_journal_is_unavailable() {
        let journal = Journal::find(Path::new("/nonexistent-root"));
        assert_eq!(journal.unavailable(Platform::Linux), [FieldId::Journal]);
    }
}
