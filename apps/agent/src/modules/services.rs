//! `services.list`: systemd services that failed or restarted. System status comes from
//! `systemctl show`. Opted-in users export their status from their own user manager.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
#[cfg(feature = "user-services")]
use std::path::PathBuf;
use std::time::Duration;

use headquarter_protocol::limits::{TEXT_BYTES, VALUE_ITEMS};
use headquarter_protocol::{FieldId, Platform, Value};

use crate::modules::Collector;
use crate::process;

#[cfg(feature = "user-services")]
mod snapshots;

#[cfg(feature = "user-services")]
pub use crate::modules::services::snapshots::refresh_user;

type Record = BTreeMap<String, String>;

const TIMEOUT: Duration = Duration::from_secs(10);

pub struct Services {
    systemd: bool,
    #[cfg(feature = "user-services")]
    root: PathBuf,
    /// Whether the last call failed, so a lasting failure is logged once.
    failing: bool,
}

impl Services {
    pub fn new(root: &Path) -> Self {
        Self {
            systemd: root.join("run/systemd/system").is_dir(),
            #[cfg(feature = "user-services")]
            root: root.to_owned(),
            failing: false,
        }
    }
}

struct Service {
    name: String,
    state: String,
    restarts: u64,
}

impl Service {
    fn valid(&self) -> bool {
        valid_name(&self.name)
            && (valid_state(&self.state) || self.state == "restarting")
            && (self.state == "failed" || self.restarts > 0)
    }

    fn record(&self, manager: Option<&str>) -> Record {
        let mut row = Record::from([
            ("name".to_owned(), self.name.clone()),
            ("state".to_owned(), self.state.clone()),
            ("restarts".to_owned(), self.restarts.to_string()),
        ]);
        if let Some(manager) = manager {
            row.insert("manager".to_owned(), manager.to_owned());
        }
        row
    }
}

/// systemd unit names use ASCII, including the backslash in escaped names.
fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= TEXT_BYTES
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b":_.@-\\".contains(&byte))
}

fn valid_state(state: &str) -> bool {
    matches!(
        state,
        "active"
            | "inactive"
            | "activating"
            | "deactivating"
            | "failed"
            | "reloading"
            | "maintenance"
            | "refreshing"
    )
}

fn query(user: bool) -> Result<Vec<Service>, String> {
    let mut arguments = vec![
        "show",
        "--no-pager",
        "--property=Id,ActiveState,SubState,NRestarts",
        "*.service",
    ];
    if user {
        arguments.insert(0, "--user");
    }
    let output = process::run("systemctl", &arguments, TIMEOUT)?;
    #[cfg(feature = "user-services")]
    if user && !complete_user_reply(&output) {
        return Err("systemctl returned incomplete user service properties".to_owned());
    }
    Ok(rows(&output))
}

fn property<'a>(block: &'a str, key: &str) -> Option<&'a str> {
    block
        .lines()
        .find_map(|line| line.strip_prefix(key)?.strip_prefix('='))
}

#[cfg(feature = "user-services")]
fn complete_user_reply(output: &str) -> bool {
    output.is_empty()
        || (!output.trim().is_empty() && output.ends_with('\n'))
            && output
                .split("\n\n")
                .filter(|block| !block.trim().is_empty())
                .all(|block| {
                    property(block, "Id")
                        .and_then(|id| id.strip_suffix(".service"))
                        .is_some_and(valid_name)
                        && property(block, "ActiveState").is_some_and(valid_state)
                        && property(block, "SubState").is_some_and(|state| !state.is_empty())
                        && property(block, "NRestarts")
                            .is_some_and(|count| count.parse::<u64>().is_ok())
                })
}

/// One block of `Key=value` lines per service: failed ones first, then restarted ones.
fn rows(output: &str) -> Vec<Service> {
    let mut rows: Vec<Service> = output
        .split("\n\n")
        .filter_map(|block| {
            let value = |key: &str| property(block, key);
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
            let name = value("Id")?.strip_suffix(".service")?;
            if health_check(name) {
                return None;
            }
            let row = Service {
                name: name.to_owned(),
                state: state.to_owned(),
                restarts,
            };
            row.valid().then_some(row)
        })
        .collect();
    rows.sort_by(|a, b| (b.state == "failed", &a.name).cmp(&(a.state == "failed", &b.name)));
    rows
}

fn system_records(system: Vec<Service>) -> Option<Vec<Record>> {
    // A partial system-only list would mark omitted services healthy. Leave it out and let
    // the last complete report go stale.
    (system.len() <= VALUE_ITEMS)
        .then(|| system.iter().map(|service| service.record(None)).collect())
}

/// With user managers, report coverage separately from service rows. A truncated source can
/// still report observed problems but cannot say whether an omitted service recovered.
#[cfg(feature = "user-services")]
fn records(
    system: Option<Vec<Service>>,
    users: Vec<(String, Option<snapshots::Snapshot>)>,
) -> Option<Vec<Record>> {
    if users.is_empty() {
        return system.and_then(system_records);
    }

    let mut managers = vec![(
        "system".to_owned(),
        system.map(|services| snapshots::Snapshot {
            complete: true,
            services,
        }),
    )];
    managers.extend(users);
    // Reserve room for coverage even if each manager's list needs to be truncated.
    let limit = VALUE_ITEMS - managers.len();
    let mut result = Vec::new();
    for failed in [true, false] {
        for (manager, snapshot) in &mut managers {
            let Some(snapshot) = snapshot else { continue };
            for service in &snapshot.services {
                if (service.state == "failed") != failed {
                    continue;
                }
                if result.len() == limit {
                    snapshot.complete = false;
                    break;
                }
                result.push(service.record((manager != "system").then_some(manager.as_str())));
            }
        }
    }
    for (manager, snapshot) in managers {
        let observed = snapshot.is_some_and(|snapshot| snapshot.complete);
        if !observed || manager != "system" {
            result.push(Record::from([
                ("manager".to_owned(), manager),
                (
                    "state".to_owned(),
                    if observed { "observed" } else { "unavailable" }.to_owned(),
                ),
            ]));
        }
    }
    Some(result)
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
        let system = match query(false) {
            Ok(rows) => {
                self.failing = false;
                Some(rows)
            }
            Err(error) => {
                if !self.failing {
                    tracing::warn!(error = %error, "agent.services.unreadable");
                }
                self.failing = true;
                None
            }
        };
        #[cfg(feature = "user-services")]
        let report = records(system, snapshots::read_users(&self.root));
        #[cfg(not(feature = "user-services"))]
        let report = system.and_then(system_records);
        if let Some(records) = report {
            values.insert(FieldId::Services, Value::Records(records));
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
        let listed = Value::Records(system_records(rows(output)).unwrap());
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
    #[cfg(feature = "user-services")]
    fn rejects_incomplete_user_service_properties() {
        let valid = "Id=web.service\nActiveState=failed\nSubState=failed\nNRestarts=0\n";
        assert!(complete_user_reply(""));
        assert!(complete_user_reply(valid));
        assert!(!complete_user_reply("Id=web.service\nActiveState="));
        assert!(!complete_user_reply(
            "Id=web.service\nActiveState=active\nNRestarts=0\n"
        ));
        assert!(!complete_user_reply(
            &valid.replace("NRestarts=0", "NRestarts=unknown")
        ));
    }

    #[test]
    #[cfg(feature = "user-services")]
    fn combines_system_and_user_units_without_treating_missing_snapshots_as_healthy() {
        let failed = "Id=web.service\nActiveState=failed\nSubState=failed\nNRestarts=0\n";
        let list = records(
            Some(rows(failed)),
            vec![
                (
                    "user:1001".to_owned(),
                    Some(snapshots::Snapshot {
                        complete: true,
                        services: rows(failed),
                    }),
                ),
                ("user:1002".to_owned(), None),
            ],
        )
        .unwrap();
        assert!(
            Value::Records(list.clone())
                .check(FieldId::Services)
                .is_ok()
        );
        assert_eq!(list[0]["name"], "web");
        assert!(!list[0].contains_key("manager"));
        assert_eq!(list[1]["name"], "web");
        assert_eq!(list[1]["manager"], "user:1001");
        assert_eq!(list[2]["state"], "observed");
        assert_eq!(list[3]["manager"], "user:1002");
        assert_eq!(list[3]["state"], "unavailable");
    }

    fn full_system_report() -> Vec<Service> {
        (0..VALUE_ITEMS)
            .map(|index| Service {
                name: format!("service-{index}"),
                state: "active".to_owned(),
                restarts: 1,
            })
            .collect()
    }

    #[test]
    fn omits_an_incomplete_system_report() {
        let system_only = system_records(full_system_report()).unwrap();
        assert_eq!(system_only.len(), VALUE_ITEMS);
        assert!(system_only.iter().all(|row| row.contains_key("name")));

        let mut oversized = full_system_report();
        oversized.extend(rows(
            "Id=web.service\nActiveState=failed\nSubState=failed\nNRestarts=0\n",
        ));
        assert!(system_records(oversized).is_none());
    }

    #[test]
    #[cfg(feature = "user-services")]
    fn caps_the_report_without_hiding_failed_services_or_claiming_complete_coverage() {
        let failed = rows("Id=web.service\nActiveState=failed\nSubState=failed\nNRestarts=0\n");
        let with_user = records(
            Some(full_system_report()),
            vec![(
                "user:1001".to_owned(),
                Some(snapshots::Snapshot {
                    complete: true,
                    services: failed,
                }),
            )],
        )
        .unwrap();
        assert_eq!(with_user.len(), VALUE_ITEMS);
        assert_eq!(with_user[0]["name"], "web");
        assert_eq!(with_user[VALUE_ITEMS - 2]["manager"], "system");
        assert_eq!(with_user[VALUE_ITEMS - 2]["state"], "unavailable");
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
