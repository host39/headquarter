//! What a rule looks for in a reading, and for how long it was there.

use std::collections::{BTreeMap, VecDeque};

use headquarter_protocol::{FieldId, Kind, Unit, Value};
use jiff::{SignedDuration, Timestamp};

/// How long all must be well before an alert ends, so one good reading in between ends none.
const CALM: SignedDuration = SignedDuration::from_mins(5);

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Check {
    /// A device makes no contact. `portable` ones run on a battery.
    Offline {
        portable: bool,
    },
    /// A number, or one of the gauges of a field, is above a limit.
    Above {
        field: FieldId,
        above: f64,
    },
    /// A disk fails its own health check, has sectors it cannot read or stopped answering.
    DiskHealth,
    ServiceFailed,
    ContainerStopped,
    ContainerUnhealthy,
    /// A service or container restarted `count` times within the rule's minutes.
    Restarts {
        field: FieldId,
        count: u32,
    },
}

/// What one instance of a reading says about a check.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Finding {
    Fine,
    /// What is wrong, for people.
    Wrong(String),
    /// Restarts so far.
    Count(u64),
}

impl Check {
    /// The field it reads; `None` for contact with the device.
    pub const fn field(&self) -> Option<FieldId> {
        match self {
            Self::Offline { .. } => None,
            Self::Above { field, .. } | Self::Restarts { field, .. } => Some(*field),
            Self::DiskHealth => Some(FieldId::Smart),
            Self::ServiceFailed => Some(FieldId::Services),
            Self::ContainerStopped | Self::ContainerUnhealthy => Some(FieldId::Containers),
        }
    }

    /// Whether an instance missing from a reading is well: the services field names only those in
    /// trouble. A disk or container that is missing is gone, not well.
    pub fn missing_is_well(&self) -> bool {
        self.field() == Some(FieldId::Services)
    }

    /// What `value` says about each instance it names.
    pub fn findings(&self, value: &Value) -> BTreeMap<String, Finding> {
        match (self, value) {
            (Self::Above { field, above }, Value::Number(number)) => {
                BTreeMap::from([(String::new(), limit(*field, "", *number, *above))])
            }
            (Self::Above { field, above }, Value::Gauges(gauges)) => gauges
                .iter()
                .map(|(name, number)| (name.clone(), limit(*field, name, *number, *above)))
                .collect(),
            (_, Value::Records(rows)) => {
                let mut findings = BTreeMap::new();
                for row in rows {
                    let key = if *self == Self::DiskHealth {
                        "disk"
                    } else {
                        "name"
                    };
                    let Some(name) = row.get(key) else { continue };
                    let name = match row.get("manager") {
                        Some(manager)
                            if self.field() == Some(FieldId::Services)
                                && user_service_manager(manager) =>
                        {
                            format!("{manager}/{name}")
                        }
                        _ => name.clone(),
                    };
                    let finding = self.row(&name, row);
                    // Two engines may each have a container of one name: the worse one counts.
                    let known: &mut Finding = findings.entry(name).or_insert(Finding::Fine);
                    match (&known, &finding) {
                        (Finding::Wrong(_), _) => {}
                        (Finding::Count(before), Finding::Count(now)) if before >= now => {}
                        _ => *known = finding,
                    }
                }
                findings
            }
            _ => BTreeMap::new(),
        }
    }

    fn row(&self, name: &str, row: &BTreeMap<String, String>) -> Finding {
        let get = |key: &str| row.get(key).map(String::as_str);
        let wrong = match self {
            Self::DiskHealth => {
                let reason = get("problem")
                    .or_else(|| (get("health") == Some("Failed")).then_some("Failed"));
                reason.map(|reason| {
                    let model = get("model").map(|model| format!(" ({model})"));
                    format!("Disk {name}{}: {reason}", model.unwrap_or_default())
                })
            }
            Self::ServiceFailed => {
                (get("state") == Some("failed")).then(|| format!("Service {name} failed"))
            }
            Self::ContainerStopped => match get("state") {
                Some("running") => None,
                state => Some(format!(
                    "Container {name} is not running ({})",
                    state.unwrap_or("state unknown")
                )),
            },
            // One without a health check, or that does not run, has no health.
            Self::ContainerUnhealthy => match get("health") {
                None | Some("healthy") => None,
                Some(health) => Some(format!("Container {name} is not healthy ({health})")),
            },
            Self::Restarts { .. } => {
                return get("restarts")
                    .and_then(|count| count.parse().ok())
                    .map_or(Finding::Fine, Finding::Count);
            }
            Self::Offline { .. } | Self::Above { .. } => None,
        };
        wrong.map_or(Finding::Fine, Finding::Wrong)
    }
}

pub(crate) fn user_service_manager(manager: &str) -> bool {
    manager.strip_prefix("user:").is_some_and(|uid| {
        uid.parse::<u32>()
            .is_ok_and(|parsed| parsed != 0 && parsed.to_string() == uid)
    })
}

fn limit(field: FieldId, instance: &str, number: f64, above: f64) -> Finding {
    if number <= above {
        return Finding::Fine;
    }
    let what = match instance {
        "" => name(field).to_owned(),
        instance => format!("{} of {instance}", name(field)),
    };
    let unit = unit(field);
    Finding::Wrong(format!("{what} is {number}{unit}, above {above}{unit}"))
}

/// The name of a field of numbers in alerts.
pub(crate) fn name(field: FieldId) -> &'static str {
    match field {
        FieldId::Cpu => "CPU use",
        FieldId::Memory => "Memory use",
        FieldId::Swap => "Swap use",
        FieldId::Load => "Load",
        FieldId::Load5 => "Load over 5 minutes",
        FieldId::Disk => "Disk use",
        FieldId::Inodes => "Inode use",
        FieldId::Temperature => "Temperature",
        _ => field.id(),
    }
}

pub(crate) fn unit(field: FieldId) -> &'static str {
    match field.field().kind {
        Kind::Number(Unit::Percent) | Kind::Gauges(Unit::Percent) => "%",
        Kind::Number(Unit::Celsius) | Kind::Gauges(Unit::Celsius) => " °C",
        _ => "",
    }
}

/// What came of a reading for one rule, device and instance.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Outcome {
    /// Wrong for long enough; what is wrong.
    Raise(String),
    /// Well for long enough.
    Calm,
    /// Neither yet.
    Wait,
}

/// How long one instance has been wrong or well, over the readings seen since the hub started.
#[derive(Clone, Debug, Default)]
pub struct Progress {
    last: Option<Timestamp>,
    wrong: Option<Timestamp>,
    well: Option<Timestamp>,
    counts: VecDeque<(Timestamp, u64)>,
}

impl Progress {
    /// A service that was not listed at `at`: it had not restarted.
    pub fn unlisted(at: Timestamp) -> Self {
        Self {
            counts: VecDeque::from([(at, 0)]),
            ..Self::default()
        }
    }

    /// Takes in a reading of `at`. Readings further apart than `gap` say nothing about the time
    /// between them.
    pub fn read(
        &mut self,
        check: &Check,
        minutes: u32,
        instance: &str,
        finding: Finding,
        at: Timestamp,
        gap: SignedDuration,
    ) -> Outcome {
        let minutes = SignedDuration::from_mins(i64::from(minutes));
        if self.last.is_some_and(|last| at.duration_since(last) > gap) {
            *self = Self::default();
        }
        self.last = Some(at);
        let (wrong, wait) = match finding {
            Finding::Fine => (None, minutes),
            Finding::Wrong(reason) => (Some(reason), minutes),
            Finding::Count(count) => (
                self.restarts(check, instance, count, at, minutes),
                SignedDuration::ZERO,
            ),
        };
        match wrong {
            Some(reason) => {
                self.well = None;
                let since = *self.wrong.get_or_insert(at);
                if at.duration_since(since) >= wait {
                    Outcome::Raise(reason)
                } else {
                    Outcome::Wait
                }
            }
            None => {
                self.wrong = None;
                let since = *self.well.get_or_insert(at);
                if at.duration_since(since) >= CALM {
                    Outcome::Calm
                } else {
                    Outcome::Wait
                }
            }
        }
    }

    fn restarts(
        &mut self,
        check: &Check,
        instance: &str,
        count: u64,
        at: Timestamp,
        within: SignedDuration,
    ) -> Option<String> {
        let &Check::Restarts { field, count: most } = check else {
            return None;
        };
        // Started by hand or created anew: counting begins again.
        if self
            .counts
            .back()
            .is_some_and(|(_, before)| *before > count)
        {
            self.counts.clear();
        }
        if self.counts.back().is_none_or(|(last, _)| *last < at) {
            self.counts.push_back((at, count));
        }
        // The reading before stays, so a device that reports seldom is watched too.
        while self.counts.len() > 2 && at.duration_since(self.counts[0].0) > within {
            self.counts.pop_front();
        }
        let restarted = count - self.counts[0].1;
        let what = if field == FieldId::Services {
            "Service"
        } else {
            "Container"
        };
        let minutes = at.duration_since(self.counts[0].0).as_mins().max(1);
        (restarted >= u64::from(most))
            .then(|| format!("{what} {instance} restarted {restarted} times in {minutes} minutes"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const GAP: SignedDuration = SignedDuration::from_mins(30);

    fn minute(minute: i64) -> Timestamp {
        Timestamp::constant(1_797_681_600 + minute * 60, 0)
    }

    fn rows(rows: &[&[(&str, &str)]]) -> Value {
        let row = |row: &&[(&str, &str)]| {
            row.iter()
                .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
                .collect()
        };
        Value::Records(rows.iter().map(row).collect())
    }

    fn wrong(check: &Check, value: &Value) -> Vec<String> {
        check
            .findings(value)
            .into_values()
            .filter_map(|finding| match finding {
                Finding::Wrong(reason) => Some(reason),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn a_limit_is_crossed_above_it_only() {
        let memory = Check::Above {
            field: FieldId::Memory,
            above: 70.0,
        };
        assert!(wrong(&memory, &Value::Number(70.0)).is_empty());
        assert_eq!(
            wrong(&memory, &Value::Number(70.1)),
            ["Memory use is 70.1%, above 70%"]
        );
        let disk = Check::Above {
            field: FieldId::Disk,
            above: 85.0,
        };
        let gauges = BTreeMap::from([("/".to_owned(), 20.0), ("/home".to_owned(), 91.0)]);
        assert_eq!(
            wrong(&disk, &Value::Gauges(gauges)),
            ["Disk use of /home is 91%, above 85%"]
        );
    }

    #[test]
    fn rows_say_what_is_wrong() {
        let disks = rows(&[
            &[("disk", "/dev/sda"), ("health", "Passed")],
            &[("disk", "/dev/sdb"), ("health", "Failed"), ("model", "X")],
            &[
                ("disk", "/dev/sdc"),
                ("health", "Passed"),
                ("problem", "8 pending sectors"),
            ],
            &[("disk", "/dev/sdd"), ("health", "Unknown")],
        ]);
        assert_eq!(
            wrong(&Check::DiskHealth, &disks),
            [
                "Disk /dev/sdb (X): Failed",
                "Disk /dev/sdc: 8 pending sectors"
            ]
        );
        let containers = rows(&[
            &[("name", "a"), ("state", "running"), ("health", "healthy")],
            &[("name", "b"), ("state", "running"), ("health", "unhealthy")],
            &[("name", "c"), ("state", "exited")],
            &[("name", "a"), ("state", "exited")],
        ]);
        assert_eq!(
            wrong(&Check::ContainerStopped, &containers),
            [
                "Container a is not running (exited)",
                "Container c is not running (exited)"
            ]
        );
        assert_eq!(
            wrong(&Check::ContainerUnhealthy, &containers),
            ["Container b is not healthy (unhealthy)"]
        );
        let services = rows(&[
            &[("name", "backup"), ("state", "failed"), ("restarts", "0")],
            &[("name", "web"), ("state", "active"), ("restarts", "3")],
        ]);
        assert_eq!(
            wrong(&Check::ServiceFailed, &services),
            ["Service backup failed"]
        );
    }

    #[test]
    fn raises_after_the_minutes_and_ends_after_a_calm_while() {
        let check = Check::Above {
            field: FieldId::Memory,
            above: 70.0,
        };
        let mut progress = Progress::default();
        let mut read = |at: i64, bad: bool, minutes: u32| {
            let finding = if bad {
                Finding::Wrong("high".to_owned())
            } else {
                Finding::Fine
            };
            progress.read(&check, minutes, "", finding, minute(at), GAP)
        };
        assert_eq!(read(0, true, 10), Outcome::Wait);
        assert_eq!(read(9, true, 10), Outcome::Wait);
        // The same reading seen twice adds no time.
        assert_eq!(read(9, true, 10), Outcome::Wait);
        assert_eq!(read(10, true, 10), Outcome::Raise("high".to_owned()));
        assert_eq!(read(11, false, 10), Outcome::Wait);
        assert_eq!(read(15, true, 10), Outcome::Wait);
        assert_eq!(read(16, false, 10), Outcome::Wait);
        assert_eq!(read(21, false, 10), Outcome::Calm);
        // Nothing is known of a long gap between two bad readings.
        assert_eq!(read(22, true, 10), Outcome::Wait);
        assert_eq!(read(60, true, 10), Outcome::Wait);
        assert_eq!(read(61, true, 0), Outcome::Raise("high".to_owned()));
    }

    #[test]
    fn counts_restarts_within_the_minutes() {
        let check = Check::Restarts {
            field: FieldId::Services,
            count: 5,
        };
        let mut progress = Progress::default();
        let mut read = |at: i64, count: u64| {
            progress.read(&check, 5, "web", Finding::Count(count), minute(at), GAP)
        };
        // Restarts from before the hub looked do not count.
        assert_eq!(read(0, 40), Outcome::Wait);
        assert_eq!(read(1, 42), Outcome::Wait);
        assert!(matches!(read(3, 45), Outcome::Raise(_)));
        // Slow restarts leave the window.
        assert_eq!(read(10, 46), Outcome::Wait);
        assert_eq!(read(16, 47), Outcome::Calm);
        // Started by hand: the count begins at zero.
        assert_eq!(read(17, 0), Outcome::Calm);
        assert!(matches!(read(18, 5), Outcome::Raise(_)));

        let mut new = Progress::unlisted(minute(0));
        let finding = Finding::Count(6);
        assert!(matches!(
            new.read(&check, 5, "web", finding, minute(1), GAP),
            Outcome::Raise(_)
        ));
    }
}
