//! A small `tracing` subscriber: one line per event on standard error, `LEVEL key field=value`.
//! systemd and procd add the time and the process. It replaces `tracing-subscriber`, which would
//! cost router flash for features the agent does not use.

use std::fmt::{self, Write as _};
use std::io::{self, Write as _};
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
    fn levels_order_from_quiet_to_verbose() {
        assert!(Level::ERROR < Verbosity::Warn.level());
        assert!(Level::DEBUG > Verbosity::Info.level());
        assert_eq!(
            serde_json::from_str::<Verbosity>(r#""debug""#).expect("parses"),
            Verbosity::Debug
        );
    }
}
