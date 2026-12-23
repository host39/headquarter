//! A small `tracing` subscriber: one line per event on standard error, `LEVEL key field=value`.
//! systemd and procd add the time and the process; a Windows service and a macOS daemon
//! write to a file, with the time. It replaces `tracing-subscriber`, which would
//! cost router flash for features the agent does not use.

use std::fmt::{self, Write as _};
use std::io::{self, Write as _};
#[cfg(any(windows, target_os = "macos"))]
use std::path::PathBuf;
#[cfg(any(windows, target_os = "macos"))]
use std::sync::Mutex;
use std::sync::atomic::{AtomicU8, Ordering};

use serde::Deserialize;
use tracing::field::{Field, Visit};
use tracing::span::{Attributes, Id, Record};
use tracing::subscriber::Interest;
use tracing::{Event, Level, Metadata, Subscriber};

/// How much the agent logs.
#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Verbosity {
    Error,
    Warn,
    #[default]
    Info,
    Debug,
}

impl Verbosity {
    fn level(self) -> Level {
        match self {
            Self::Error => Level::ERROR,
            Self::Warn => Level::WARN,
            Self::Info => Level::INFO,
            Self::Debug => Level::DEBUG,
        }
    }
}

/// Writes events at or above its verbosity. The verbosity can change once the config is read.
pub struct Lines {
    verbosity: AtomicU8,
}

static LINES: Lines = Lines {
    verbosity: AtomicU8::new(Verbosity::Info as u8),
};

/// Installs the subscriber process-wide at `info`.
pub fn install() {
    // Fails only when a subscriber is already installed, as in tests; that one stays.
    let _ = tracing::subscriber::set_global_default(&LINES);
}

/// Sets the verbosity from the config.
pub fn set(verbosity: Verbosity) {
    LINES.verbosity.store(verbosity as u8, Ordering::Relaxed);
}

/// Where a service's lines go.
#[cfg(any(windows, target_os = "macos"))]
static FILE: Mutex<Option<PathBuf>> = Mutex::new(None);

/// A log file is set aside as `<name>.old` once it is this large, so two of them are kept.
#[cfg(any(windows, target_os = "macos"))]
const FILE_BYTES: u64 = 1024 * 1024;

/// Sends every further line to the end of the file at `path` instead of standard error.
#[cfg(any(windows, target_os = "macos"))]
pub fn to_file(path: PathBuf) {
    if let Ok(mut file) = FILE.lock() {
        *file = Some(path);
    }
}

/// Writes `line` to the log file, if there is one.
#[cfg(any(windows, target_os = "macos"))]
fn append(line: &str) -> bool {
    use std::fs::{self, OpenOptions};

    let Ok(file) = FILE.lock() else {
        return false;
    };
    let Some(path) = file.as_ref() else {
        return false;
    };
    if fs::metadata(path).is_ok_and(|meta| meta.len() >= FILE_BYTES) {
        let _ = fs::rename(path, path.with_extension("log.old"));
    }
    let time = timestamp(crate::system::now() / 1000);
    // Nothing useful can be done when the disk is full.
    if let Ok(mut file) = OpenOptions::new().create(true).append(true).open(path) {
        let _ = file.write_all(format!("{time} {line}").as_bytes());
    }
    true
}

/// `2026-12-23T10:24:40Z` for Unix seconds.
#[cfg(any(windows, target_os = "macos", test))]
fn timestamp(seconds: u64) -> String {
    let (days, second) = (seconds / 86_400, seconds % 86_400);
    // Days since 0000-03-01, in eras of 400 years, so a leap day ends its year.
    let shifted = days + 719_468;
    let (era, day) = (shifted / 146_097, shifted % 146_097);
    let year = (day - day / 1_460 + day / 36_524 - day / 146_096) / 365;
    let of_year = day - (365 * year + year / 4 - year / 100);
    let month = (5 * of_year + 2) / 153;
    let date = of_year - (153 * month + 2) / 5 + 1;
    let (month, turn) = if month < 10 {
        (month + 3, 0)
    } else {
        (month - 9, 1)
    };
    format!(
        "{:04}-{month:02}-{date:02}T{:02}:{:02}:{:02}Z",
        era * 400 + year + turn,
        second / 3600,
        second / 60 % 60,
        second % 60
    )
}

impl Lines {
    fn verbosity(&self) -> Verbosity {
        match self.verbosity.load(Ordering::Relaxed) {
            0 => Verbosity::Error,
            1 => Verbosity::Warn,
            2 => Verbosity::Info,
            _ => Verbosity::Debug,
        }
    }
}

impl Subscriber for &'static Lines {
    /// The verbosity can change after a callsite registers, so every event asks [`enabled`].
    fn register_callsite(&self, _metadata: &'static Metadata<'static>) -> Interest {
        Interest::sometimes()
    }

    fn enabled(&self, metadata: &Metadata<'_>) -> bool {
        *metadata.level() <= self.verbosity().level()
    }

    fn new_span(&self, _span: &Attributes<'_>) -> Id {
        Id::from_u64(1)
    }

    fn record(&self, _span: &Id, _values: &Record<'_>) {}

    fn record_follows_from(&self, _span: &Id, _follows: &Id) {}

    fn event(&self, event: &Event<'_>) {
        let mut line = Line(String::with_capacity(128));
        line.0.push_str(event.metadata().level().as_str());
        event.record(&mut line);
        line.0.push('\n');
        #[cfg(any(windows, target_os = "macos"))]
        if append(&line.0) {
            return;
        }
        // Nothing useful can be done when standard error is gone.
        let _ = io::stderr().lock().write_all(line.0.as_bytes());
    }

    fn enter(&self, _span: &Id) {}

    fn exit(&self, _span: &Id) {}
}

/// Collects an event's fields: the message (the dotted key) first, then `name=value`.
struct Line(String);

impl Visit for Line {
    fn record_str(&mut self, field: &Field, value: &str) {
        if field.name() == "message" {
            let _ = write!(self.0, " {value}");
        } else {
            let _ = write!(self.0, " {}={value:?}", field.name());
        }
    }

    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        if field.name() == "message" {
            let _ = write!(self.0, " {value:?}");
        } else {
            let _ = write!(self.0, " {}={value:?}", field.name());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn writes_the_time_in_utc() {
        assert_eq!(timestamp(0), "1970-01-01T00:00:00Z");
        assert_eq!(timestamp(951_782_400), "2000-02-29T00:00:00Z");
        assert_eq!(timestamp(1_798_021_480), "2026-12-23T10:24:40Z");
        assert_eq!(timestamp(1_798_761_599), "2026-12-31T23:59:59Z");
    }

    #[test]
    fn levels_order_from_quiet_to_verbose() {
        assert!(Level::ERROR < Verbosity::Warn.level());
        assert!(Level::DEBUG > Verbosity::Info.level());
        assert_eq!(
            serde_json::from_str::<Verbosity>(r#""debug""#).expect("parses"),
            Verbosity::Debug
        );
    }
}
