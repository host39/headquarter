//! Alert rules and the ones built into the hub.

use headquarter_protocol::FieldId;
use uuid::Uuid;

use crate::domains::alerts::entities::alert::Severity;
use crate::domains::alerts::entities::check::{Check, name, unit};

/// Sensors of the processor: their names differ by maker and kernel driver.
const CPU_SENSORS: [&str; 6] = [
    "coretemp*",
    "k10temp*",
    "zenpower*",
    "x86_pkg_temp*",
    "cpu*",
    "acpitz*",
];

#[derive(Clone, Debug, PartialEq)]
pub struct Rule {
    pub key: String,
    pub severity: Severity,
    pub check: Check,
    /// How long it must stay wrong before the alert; for restarts, the time they are counted in.
    pub minutes: u32,
    pub enabled: bool,
    /// Only these devices; empty for every device.
    pub devices: Vec<Uuid>,
    pub skip_devices: Vec<Uuid>,
    /// Only these mounts, sensors, services or containers; empty for all. A `*` at the end
    /// matches any rest.
    pub only: Vec<String>,
    pub skip: Vec<String>,
}

impl Rule {
    pub fn new(key: &str, severity: Severity, check: Check, minutes: u32) -> Self {
        Self {
            key: key.to_owned(),
            severity,
            check,
            minutes,
            enabled: true,
            devices: Vec::new(),
            skip_devices: Vec::new(),
            only: Vec::new(),
            skip: Vec::new(),
        }
    }

    /// When it raises an alert, in words.
    pub fn condition(&self) -> String {
        let time = span(self.minutes);
        let what = match self.check {
            Check::Offline { portable: false } => {
                return format!("A device made no contact for {time}");
            }
            Check::Offline { portable: true } => {
                return format!("A device with a battery made no contact for {time}");
            }
            Check::Restarts { field, count } => {
                let what = if field == FieldId::Services {
                    "service"
                } else {
                    "container"
                };
                return format!("A {what} restarted {count} times in {time}");
            }
            Check::Above { field, above } => {
                format!("{} above {above}{}", name(field), unit(field))
            }
            Check::DiskHealth => "A disk reports a problem".to_owned(),
            Check::ServiceFailed => "A service failed".to_owned(),
            Check::ContainerStopped => "A container is not running".to_owned(),
            Check::ContainerUnhealthy => "A container is not healthy".to_owned(),
        };
        if self.minutes == 0 {
            what
        } else {
            format!("{what} for {time}")
        }
    }

    pub fn watches(&self, device: Uuid) -> bool {
        self.enabled
            && (self.devices.is_empty() || self.devices.contains(&device))
            && !self.skip_devices.contains(&device)
    }

    pub fn includes(&self, instance: &str) -> bool {
        let named = |patterns: &[String]| patterns.iter().any(|entry| matches(entry, instance));
        (self.only.is_empty() || named(&self.only)) && !named(&self.skip)
    }
}

fn matches(pattern: &str, instance: &str) -> bool {
    match pattern.strip_suffix('*') {
        Some(start) => instance.starts_with(start),
        None => pattern == instance,
    }
}

/// The built-in rules. Their limits are what Monit watched on the servers Headquarter took over
/// from (#167), a cycle counted as a minute.
/// `1 minute`, `90 minutes`, `24 hours`.
fn span(minutes: u32) -> String {
    let (count, unit) = if minutes > 0 && minutes.is_multiple_of(60) {
        (minutes / 60, "hour")
    } else {
        (minutes, "minute")
    };
    format!("{count} {unit}{}", if count == 1 { "" } else { "s" })
}

pub fn defaults() -> Vec<Rule> {
    use Severity::{Critical, Warning};

    let above = |field, above| Check::Above { field, above };
    let restarts = |field| Check::Restarts { field, count: 5 };
    vec![
        Rule::new(
            "device-offline",
            Critical,
            Check::Offline { portable: false },
            5,
        ),
        // A laptop or phone is away or asleep for hours without anything being wrong.
        Rule::new(
            "portable-offline",
            Warning,
            Check::Offline { portable: true },
            24 * 60,
        ),
        Rule::new("memory-high", Warning, above(FieldId::Memory, 70.0), 10),
        Rule::new("memory-critical", Critical, above(FieldId::Memory, 85.0), 3),
        Rule::new("cpu-high", Warning, above(FieldId::Cpu, 70.0), 10),
        Rule::new("cpu-critical", Critical, above(FieldId::Cpu, 85.0), 3),
        Rule::new("load-high", Warning, above(FieldId::Load5, 2.0), 15),
        Rule::new("swap-high", Warning, above(FieldId::Swap, 50.0), 0),
        Rule {
            only: CPU_SENSORS.map(str::to_owned).to_vec(),
            ..Rule::new(
                "cpu-temperature",
                Warning,
                above(FieldId::Temperature, 60.0),
                2,
            )
        },
        Rule::new("disk-full", Critical, above(FieldId::Disk, 85.0), 0),
        Rule::new("inodes-full", Critical, above(FieldId::Inodes, 90.0), 0),
        Rule::new("disk-health", Critical, Check::DiskHealth, 0),
        // Scheduled jobs run by a systemd timer are services too.
        Rule::new("service-failed", Critical, Check::ServiceFailed, 0),
        Rule::new("service-restarts", Warning, restarts(FieldId::Services), 5),
        Rule::new("container-stopped", Critical, Check::ContainerStopped, 10),
        Rule::new(
            "container-unhealthy",
            Critical,
            Check::ContainerUnhealthy,
            10,
        ),
        Rule::new(
            "container-restarts",
            Warning,
            restarts(FieldId::Containers),
            5,
        ),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_rule_picks_devices_and_instances() {
        let (nas, router) = (Uuid::from_u128(1), Uuid::from_u128(2));
        let mut rule = Rule::new("a", Severity::Warning, Check::DiskHealth, 0);
        assert!(rule.watches(nas) && rule.includes("/dev/sda"));
        rule.skip_devices = vec![nas];
        assert!(!rule.watches(nas) && rule.watches(router));
        rule.devices = vec![nas];
        assert!(!rule.watches(router));
        rule.only = vec!["/mnt/*".to_owned(), "/".to_owned()];
        rule.skip = vec!["/mnt/backup".to_owned()];
        assert!(rule.includes("/mnt/data") && rule.includes("/"));
        assert!(!rule.includes("/mnt/backup") && !rule.includes("/home"));
    }

    #[test]
    fn the_temperature_rule_reads_the_processor_only() {
        let rules = defaults();
        let rule = rules
            .iter()
            .find(|rule| rule.key == "cpu-temperature")
            .expect("built in");
        assert!(rule.includes("coretemp Package id 0") && rule.includes("cpu-thermal"));
        assert!(!rule.includes("nvme Composite"));
    }
}
