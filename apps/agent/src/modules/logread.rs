//! OpenWrt's system log (`logread`, #36) from `logread -t`, which adds each line's Unix time in
//! milliseconds after the date: `Thu Dec 19 12:00:00 2026 [1766145600.123] daemon.err
//! dnsmasq[812]: message`. `logread` has no position of its own, so the agent keeps the newest
//! time it sent and how many lines carried that time, and skips what it already sent.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use headquarter_protocol::limits::LOG_LINES;
use headquarter_protocol::{FieldId, Level, Line, Platform, Policy, Source};

use crate::modules::Tail;
use crate::process;
use crate::system::clean;

/// Where `logread` is looked for under the root.
const PROGRAMS: &[&str] = &["sbin/logread", "usr/sbin/logread"];

/// The newest time sent and how many lines with that time were sent.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Mark {
    time: u64,
    count: usize,
}

pub struct Logread {
    program: Option<PathBuf>,
    mark: Option<Mark>,
    failing: bool,
}

impl Logread {
    /// Reads with the `logread` found under `root` (normally `/`), if any.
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
            mark: None,
            failing: false,
        }
    }

    /// Adds the lines after the mark at or above `minimum` and moves the mark to the newest line.
    /// Without a mark (just shared) it only sets the mark.
    fn parse(&mut self, output: &str, minimum: Level, lines: &mut Vec<Line>) {
        let parsed: Vec<Line> = output.lines().filter_map(line).collect();
        let Some(newest) = parsed.iter().map(|line| line.time).max() else {
            return;
        };
        let at_newest = parsed.iter().filter(|line| line.time == newest).count();
        let Some(mark) = self.mark else {
            self.mark = Some(Mark {
                time: newest,
                count: at_newest,
            });
            return;
        };
        let mut skip = mark.count;
        let mut fresh: Vec<Line> = parsed
            .into_iter()
            .filter(|line| match line.time.cmp(&mark.time) {
                std::cmp::Ordering::Less => false,
                std::cmp::Ordering::Equal if skip > 0 => {
                    skip -= 1;
                    false
                }
                _ => true,
            })
            .filter(|line| line.level >= minimum)
            .collect();
        // Keep the newest lines when more came than one batch holds.
        if fresh.len() > LOG_LINES {
            fresh.drain(..fresh.len() - LOG_LINES);
        }
        lines.extend(fresh);
        self.mark = Some(if newest == mark.time {
            Mark {
                time: newest,
                count: at_newest.max(mark.count),
            }
        } else {
            Mark {
                time: newest,
                count: at_newest,
            }
        });
    }
}

/// One line of `logread -t`; `None` for anything else.
fn line(text: &str) -> Option<Line> {
    let (_, rest) = text.split_once(" [")?;
    let (stamp, rest) = rest.split_once("] ")?;
    let (seconds, millis) = stamp.split_once('.')?;
    let time = seconds
        .parse::<u64>()
        .ok()?
        .checked_mul(1000)?
        .checked_add(millis.parse::<u64>().ok()?)?;
    let (facility, rest) = rest.split_once(' ')?;
    let (_, priority) = facility.split_once('.')?;
    let level = Level::syslog(match priority {
        "emerg" => 0,
        "alert" => 1,
        "crit" => 2,
        "err" => 3,
        "warn" => 4,
        "notice" => 5,
        "info" => 6,
        "debug" => 7,
        _ => return None,
    });
    let mut extra = BTreeMap::new();
    let (name, message) = match rest.split_once(": ") {
        Some((head, message)) if !head.contains(' ') => {
            let name = match head.split_once('[') {
                Some((name, pid)) => {
                    if let Some(pid) = pid.strip_suffix(']').and_then(clean) {
                        extra.insert("pid".to_owned(), pid);
                    }
                    name
                }
                None => head,
            };
            (clean(name)?, message)
        }
        _ => ("syslog".to_owned(), rest),
    };
    let message = Line::clean(message);
    if message.is_empty() {
        return None;
    }
    Some(Line {
        time,
        level,
        source: Source::Logread,
        name,
        path: None,
        message,
        extra,
    })
}

impl Tail for Logread {
    fn fields(&self, _platform: Platform) -> Vec<FieldId> {
        vec![FieldId::Logread]
    }

    fn unavailable(&self, _platform: Platform) -> Vec<FieldId> {
        if self.program.is_none() {
            vec![FieldId::Logread]
        } else {
            Vec::new()
        }
    }

    fn read(&mut self, policy: &Policy, lines: &mut Vec<Line>) {
        if !policy.fields.contains(&FieldId::Logread) {
            self.mark = None;
            return;
        }
        let Some(program) = self.program.clone() else {
            return;
        };
        match process::run(&program.to_string_lossy(), &["-t"], process::TIMEOUT) {
            Ok(output) => {
                self.failing = false;
                self.parse(&output, policy.level(FieldId::Logread), lines);
            }
            Err(error) => {
                if !self.failing {
                    tracing::warn!(error = %error, "agent.logs.logread-unreadable");
                }
                self.failing = true;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIRST: &str = "\
Thu Dec 19 12:00:00 2026 [1766145600.100] daemon.info dnsmasq[812]: started
Thu Dec 19 12:00:00 2026 [1766145600.100] kern.warn kernel: [   12.5] eth0: link down
";

    #[test]
    fn parses_logread_lines() {
        let lines: Vec<Line> = FIRST.lines().filter_map(line).collect();
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0].time, 1_766_145_600_100);
        assert_eq!(
            (lines[0].name.as_str(), lines[0].level),
            ("dnsmasq", Level::Info)
        );
        assert_eq!(lines[0].extra["pid"], "812");
        assert_eq!(lines[1].name, "kernel");
        assert_eq!(lines[1].level, Level::Warning);
        assert_eq!(lines[1].message, "[   12.5] eth0: link down");
        assert!(line("Thu Dec 19 12:00:00 2026 daemon.info x: no timestamp").is_none());
        let bare = line("Thu Dec 19 12:00:00 2026 [1.000] user.err some text without a tag")
            .expect("line");
        assert_eq!(bare.name, "syslog");
    }

    #[test]
    fn sends_only_lines_after_the_mark() {
        let mut logread = Logread::new(None);
        let mut lines = Vec::new();
        logread.parse(FIRST, Level::Info, &mut lines);
        assert!(lines.is_empty(), "the first read only marks the end");
        let second = format!(
            "{FIRST}Thu Dec 19 12:00:00 2026 [1766145600.100] daemon.err odhcpd[9]: same millisecond
Thu Dec 19 12:00:01 2026 [1766145601.000] daemon.debug odhcpd[9]: quiet
Thu Dec 19 12:00:01 2026 [1766145601.000] daemon.err odhcpd[9]: later
"
        );
        logread.parse(&second, Level::Info, &mut lines);
        let messages: Vec<&str> = lines.iter().map(|line| line.message.as_str()).collect();
        assert_eq!(messages, ["same millisecond", "later"]);
        lines.clear();
        logread.parse(&second, Level::Info, &mut lines);
        assert!(lines.is_empty());
    }
}
