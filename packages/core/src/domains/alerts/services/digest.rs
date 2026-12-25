//! One message for everything a channel has not heard yet, so a server that goes down with ten
//! containers is one message, not ten.

use crate::domains::alerts::entities::{Alert, Resolution, Severity};
use crate::ports::notifier::Message;

/// Lines of a message; the portal lists the rest.
const LINES: usize = 20;

/// Why an alert is in the message.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum News {
    New,
    /// Still open a day later, and nobody acknowledged it.
    Reminder,
    Over,
}

/// The message about `items`, each with the name of its device; there is at least one.
pub fn digest(items: &[(News, Alert, String)]) -> Message {
    let line = |(news, alert, device): &(News, Alert, String)| {
        let mark = match (news, alert.resolution, alert.severity) {
            (News::New, _, Severity::Critical) => "Critical",
            (News::New, _, Severity::Warning) => "Warning",
            (News::Reminder, ..) => "Still open",
            (News::Over, Some(Resolution::Recovered), _) => "Recovered",
            (News::Over, ..) => "No longer watched",
        };
        format!("{mark}: {device}: {}", alert.summary)
    };
    let title = if let [only] = items {
        line(only)
    } else {
        let count = |wanted: News| items.iter().filter(|(news, ..)| *news == wanted).count();
        let (new, open, over) = (count(News::New), count(News::Reminder), count(News::Over));
        let parts = [
            (new, format!("{new} new")),
            (open, format!("{open} still open")),
            (over, format!("{over} ended")),
        ]
        .into_iter()
        .filter(|(count, _)| *count > 0)
        .map(|(_, part)| part)
        .collect::<Vec<_>>()
        .join(", ");
        format!("Alerts: {parts}")
    };
    let mut lines: Vec<String> = items
        .iter()
        .take(LINES)
        .map(|item| {
            let started = item.1.fired_at.strftime("%Y-%m-%d %H:%M UTC");
            format!("{}\nSince {started}", line(item))
        })
        .collect();
    if items.len() > LINES {
        lines.push(format!("And {} more.", items.len() - LINES));
    }
    Message {
        title,
        text: lines.join("\n\n"),
        urgent: items
            .iter()
            .any(|(news, alert, _)| *news != News::Over && alert.severity == Severity::Critical),
    }
}
