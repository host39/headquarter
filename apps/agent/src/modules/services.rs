//! `services.list` (#167): the systemd services that failed or that systemd restarted, from
//! `systemctl show`, which any user may ask. A scheduled job run by a timer is a service too, so
//! a job that fails is listed until it runs well. Healthy services are not named.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::time::Duration;

use headquarter_protocol::limits::VALUE_ITEMS;
use headquarter_protocol::{FieldId, Platform, Value};

use crate::modules::Collector;
use crate::process;
use crate::system::clean;

type Record = BTreeMap<String, String>;

const TIMEOUT: Duration = Duration::from_secs(10);

pub struct Services {
    systemd: bool,
    /// Whether the last call failed, so a lasting failure is logged once.
    failing: bool,
}

impl Services {
    pub fn new(root: &Path) -> Self {
        Self {
            systemd: root.join("run/systemd/system").is_dir(),
            failing: false,
        }
    }
}

/// The rows of `systemctl show` output, one block of `Key=value` lines per service: failed ones
/// first, then restarted ones.
fn rows(output: &str) -> Vec<Record> {
    let mut rows: Vec<(bool, Record)> = output
        .split("\n\n")
        .filter_map(|block| {
            let value = |key: &str| {
                block
                    .lines()
                    .find_map(|line| line.strip_prefix(key)?.strip_prefix('='))
            };
            let active = value("ActiveState")?;
            let restarts: u64 = value("NRestarts")
                .and_then(|count| count.parse().ok())
                .unwrap_or_default();
            let failed = active == "failed";
            if !failed && restarts == 0 {
                return None;
            }
            let state = if value("SubState")? == "auto-restart" {
                "restarting"
            } else {
                active
            };
            let name = clean(value("Id")?.trim_end_matches(".service"))?;
            if health_check(&name) {
                return None;
            }
            let row = Record::from([
                ("name".to_owned(), name),
                ("state".to_owned(), clean(state)?),
                ("restarts".to_owned(), restarts.to_string()),
            ]);
            Some((failed, row))
        })
        .collect();
    rows.sort_by(|(a_failed, a), (b_failed, b)| {
        (b_failed, &a["name"]).cmp(&(a_failed, &b["name"]))
    });
    rows.truncate(VALUE_ITEMS);
    rows.into_iter().map(|(_, row)| row).collect()
}

/// Whether a unit is one that Podman makes to run a container's health check, named after the
/// container's id. It fails with the check, which `containers.list` reports as the health.
fn health_check(name: &str) -> bool {
    let id = name.split('-').next().unwrap_or_default();
    id.len() == 64 && id.bytes().all(|byte| byte.is_ascii_hexdigit())
}

impl Collector for Services {
    fn fields(&self, _platform: Platform) -> Vec<FieldId> {
        vec![FieldId::Services]
    }

    fn unavailable(&self, _platform: Platform) -> Vec<FieldId> {
        if self.systemd {
            Vec::new()
        } else {
            vec![FieldId::Services]
        }
    }

    fn collect(&mut self, wanted: &BTreeSet<FieldId>, values: &mut BTreeMap<FieldId, Value>) {
        if !self.systemd || !wanted.contains(&FieldId::Services) {
            return;
        }
        let arguments = [
            "show",
            "--no-pager",
            "--property=Id,ActiveState,SubState,NRestarts",
            "*.service",
        ];
        match process::run("systemctl", &arguments, TIMEOUT) {
            Ok(output) => {
                self.failing = false;
                values.insert(FieldId::Services, Value::Records(rows(&output)));
            }
            Err(error) => {
                if !self.failing {
                    tracing::warn!(error = %error, "agent.services.unreadable");
                }
                self.failing = true;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::modules::fixture;

    #[test]
    fn lists_failed_and_restarted_services_only() {
        let output = "Id=ssh.service\nActiveState=active\nSubState=running\nNRestarts=0\n\n\
            Id=app.service\nActiveState=activating\nSubState=auto-restart\nNRestarts=4\n\n\
            NRestarts=0\nId=nightly-backup.service\nActiveState=failed\nSubState=failed\n\n\
            Id=back.service\nActiveState=active\nSubState=running\nNRestarts=2\n\n\
            Id=b6fc3edbc1bac89d47df67e5027c3b9716019c5328c0336e16fb089f25d2c3d7-706afd903e71de93.service\n\
            ActiveState=failed\nSubState=failed\nNRestarts=0\n";
        let listed = Value::Records(rows(output));
        assert!(listed.check(FieldId::Services).is_ok());
        let Value::Records(rows) = listed else {
            unreachable!()
        };
        let shown: Vec<_> = rows
            .iter()
            .map(|row| [&*row["name"], &*row["state"], &*row["restarts"]])
            .collect();
        assert_eq!(
            shown,
            [
                ["nightly-backup", "failed", "0"],
                ["app", "restarting", "4"],
                ["back", "active", "2"],
            ]
        );
    }

    #[test]
    fn is_unavailable_without_systemd() {
        let mut services = Services::new(&fixture("server"));
        assert_eq!(
            services.unavailable(Platform::Linux),
            vec![FieldId::Services]
        );
        let mut values = BTreeMap::new();
        services.collect(&BTreeSet::from([FieldId::Services]), &mut values);
        assert!(values.is_empty());
    }
}
