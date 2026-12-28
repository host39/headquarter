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

/// The fields read of an entry; the cursor and the time always come with it.
const FIELDS: &str = "MESSAGE,PRIORITY,SYSLOG_IDENTIFIER,_COMM,_PID,_SYSTEMD_UNIT,CONTAINER_ID";

/// Most bytes of one entry. A longer one is skipped and counted.
const ENTRY_BYTES: usize = 64 * 1024;

/// Most bytes of one read; the next one goes on behind it.
const READ_BYTES: usize = 8 * 1024 * 1024;

/// When a full read ends this far in the past, the agent jumps to the present.
const BEHIND: u64 = 5 * 60 * 1000;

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
    skipped: u64,
    /// The time of the newest entry of the running read.
    newest: Option<u64>,
    /// The last read failed, perhaps on a huge entry: the next goes without long fields.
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
            skipped: 0,
            newest: None,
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
        let mut arguments = vec![
            "--output=json".to_owned(),
            format!("--output-fields={FIELDS}"),
            "--no-pager".to_owned(),
            "--quiet".to_owned(),
            format!("--priority=0..{}", minimum.priority()),
            format!("--lines={LOG_LINES}"),
            position,
        ];
        // Long fields are printed too, not `null`. `journalctl` then holds the whole entry in
        // memory, so after a failure one read goes without them and passes a huge entry.
        if !self.failing {
            arguments.push("--all".to_owned());
        }
        Some(arguments)
    }

    /// One line of `journalctl`'s JSON output; moves the position past its entry.
    fn entry(&mut self, entry: &[u8], lines: &mut Vec<Line>) {
        let Ok(Value::Object(entry)) = serde_json::from_slice::<Value>(entry) else {
            return;
        };
        if let Some(cursor) = entry.get("__CURSOR").and_then(Value::as_str) {
            self.position = Some(Position::After(cursor.to_owned()));
        }
        // A field an entry holds twice comes as a list; the first one counts.
        let text = |key: &str| {
            let value = entry.get(key)?;
            let first = value.as_array().and_then(|values| values.first());
            first.unwrap_or(value).as_str().and_then(clean)
        };
        self.newest = text("__REALTIME_TIMESTAMP")
            .and_then(|micros| micros.parse::<u64>().ok())
            .map(|micros| micros / 1000);
        // The output of a container whose engine logs to the journal, Podman's default. It is
        // shared as `logs.docker` or `logs.podman`, never as part of the system journal.
        if entry.contains_key("CONTAINER_ID") {
            return;
        }
        // `null` stands for a field too long to print.
        let unprinted = entry.get("MESSAGE").is_some_and(Value::is_null);
        self.skipped += u64::from(unprinted);
        let Some(message) = entry.get("MESSAGE").and_then(message) else {
            return;
        };
        let message = Line::clean(&message);
        if message.is_empty() {
            return;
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

    /// Looks for the cursor of an entry too long to read, anywhere in it, as `journalctl`
    /// prints the fields in any order. Keeps only the end of `part` for the next look.
    fn pass(&mut self, part: &mut Vec<u8>, found: &mut bool) {
        const NAME: &[u8] = b"\"__CURSOR\":\"";
        if !*found
            && let Some(at) = part.windows(NAME.len()).position(|window| window == NAME)
            && let rest = &part[at + NAME.len()..]
            && let Some(end) = rest.iter().position(|byte| *byte == b'"')
        {
            let cursor = String::from_utf8_lossy(&rest[..end]).into_owned();
            self.position = Some(Position::After(cursor));
            *found = true;
        }
        part.drain(..part.len().saturating_sub(512));
    }

    /// Reads what `program` prints, entry by entry, so entries taken before a failure or the
    /// size limit are not read again.
    fn run(
        &mut self,
        program: &str,
        arguments: &[&str],
        lines: &mut Vec<Line>,
    ) -> Result<(), String> {
        let mut entry = Vec::new();
        let (mut long, mut found) = (false, false);
        let mut entries = 0;
        self.newest = None;
        let end = process::stream(
            program,
            arguments,
            process::TIMEOUT,
            READ_BYTES,
            &mut |bytes| {
                for piece in bytes.split_inclusive(|byte| *byte == b'\n') {
                    let ends = piece.ends_with(b"\n");
                    entry.extend_from_slice(piece);
                    if !long && entry.len() > ENTRY_BYTES {
                        (long, found) = (true, false);
                        self.skipped += 1;
                        entries += 1;
                    }
                    if long {
                        self.pass(&mut entry, &mut found);
                    }
                    if ends {
                        if !long {
                            self.entry(&entry, lines);
                            entries += 1;
                        } else if !found {
                            self.position = Some(Position::Since(now() / 1000));
                        }
                        entry.clear();
                        long = false;
                    }
                }
            },
        )?;
        // A full read that is still far back, or gives no time at all, would fall further
        // behind each time.
        let full = end == process::End::Full || entries >= LOG_LINES;
        if full && self.newest.is_none_or(|time| time + BEHIND < now()) {
            self.position = Some(Position::Since(now() / 1000));
            self.skipped += 1;
            lines.push(Line {
                time: now(),
                level: Level::Error,
                source: Source::Journal,
                name: "headquarter-agent".to_owned(),
                path: None,
                message: "The journal ran ahead of the agent: the entries from here to now \
                          were not read."
                    .to_owned(),
                extra: std::collections::BTreeMap::new(),
            });
        }
        Ok(())
    }
}

/// A journal message: text, bytes as an array of numbers when it is not valid UTF-8, or a list
/// of texts when the entry holds the field more than once.
fn message(value: &Value) -> Option<String> {
    match value {
        Value::String(text) => Some(text.clone()),
        Value::Array(parts) if parts.iter().any(|part| !part.is_number()) => {
            let parts: Vec<String> = parts.iter().filter_map(message).collect();
            Some(parts.join(" "))
        }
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

    fn skipped(&mut self) -> u64 {
        std::mem::take(&mut self.skipped)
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
        match self.run(&program.to_string_lossy(), &arguments, lines) {
            Ok(()) => self.failing = false,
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

    use uuid::Uuid;

    use super::*;

    /// A fake `journalctl` that records its arguments in `args` beside it and prints `output`.
    fn fake(output: &str) -> PathBuf {
        let directory = std::env::temp_dir().join(format!("hq-journal-{}", Uuid::now_v7()));
        fs::create_dir_all(&directory).expect("directory");
        let output_file = directory.join("output");
        fs::write(&output_file, output).expect("output");
        let program = directory.join("journalctl");
        let text = directory.join("text");
        fs::write(
            &text,
            format!(
                "#!/bin/sh\necho \"$@\" > {}\ncat {}\n",
                directory.join("args").display(),
                output_file.display()
            ),
        )
        .expect("script");
        // Another process writes the program: a test that starts one at this moment would hand
        // it our open file, and a file open for writing cannot run ("Text file busy").
        let made = std::process::Command::new("install")
            .args(["-m", "755"])
            .args([&text, &program])
            .status();
        assert!(made.is_ok_and(|status| status.success()), "install");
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
            r#"{"__CURSOR":"s=3","SYSLOG_IDENTIFIER":"wiki","_COMM":"conmon","CONTAINER_ID":"528bb9d4c426","MESSAGE":"shared as logs.podman"}"#,
            "\n",
            r#"{"__CURSOR":"s=4","MESSAGE":"   "}"#,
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
        assert!(args.contains("--after-cursor=s=4"), "{args}");

        // Turned off and on again: back to the end.
        journal.read(&Policy::default(), &mut lines);
        let mut again = Vec::new();
        journal.read(&shared(Level::Info), &mut again);
        assert!(again.is_empty());
    }

    #[test]
    fn a_large_or_doubled_field_does_not_cost_the_lines_around_it() {
        let large = format!(
            "{{\"__CURSOR\":\"s=2\",\"MESSAGE\":\"{}\"}}\n",
            "x".repeat(4 * ENTRY_BYTES)
        );
        let program = fake(&format!(
            "{}\n{large}{}\n",
            r#"{"__CURSOR":"s=1","MESSAGE":"before"}"#,
            r#"{"__CURSOR":"s=3","SYSLOG_IDENTIFIER":["app","two"],"MESSAGE":["a","b"]}"#,
        ));
        let mut journal = Journal::new(Some(program));
        let mut lines = Vec::new();
        journal.read(&shared(Level::Debug), &mut lines);
        journal.read(&shared(Level::Debug), &mut lines);
        let read: Vec<_> = lines
            .iter()
            .map(|line| (line.name.as_str(), line.message.as_str()))
            .collect();
        assert_eq!(read, [("journal", "before"), ("app", "a b")]);
        assert_eq!((journal.skipped(), journal.skipped()), (1, 0));
    }

    #[test]
    fn jumps_ahead_when_far_behind() {
        let entries: String = (0..LOG_LINES)
            .map(|at| {
                format!(
                    "{{\"__CURSOR\":\"s={at}\",\"__REALTIME_TIMESTAMP\":\"1\",\"MESSAGE\":\"m\"}}\n"
                )
            })
            .collect();
        let mut journal = Journal::new(Some(fake(&entries)));
        let mut lines = Vec::new();
        journal.read(&shared(Level::Info), &mut lines);
        journal.read(&shared(Level::Info), &mut lines);
        assert_eq!(lines.len(), LOG_LINES + 1);
        assert!(lines[LOG_LINES].message.contains("ran ahead"));
        assert!(matches!(journal.position, Some(Position::Since(_))));
    }

    #[test]
    fn without_journalctl_the_journal_is_unavailable() {
        let journal = Journal::find(Path::new("/nonexistent-root"));
        assert_eq!(journal.unavailable(Platform::Linux), [FieldId::Journal]);
    }
}
