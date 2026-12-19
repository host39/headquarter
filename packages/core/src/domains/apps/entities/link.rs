//! Where apps run (#99): the hub links each app in the apps file to the Docker or Podman
//! containers its devices report (#37). An app's configured container comes first; else every
//! container whose `headquarter.app` label names the app; else the app has no link. Names are never
//! matched. The link is worked out from the latest containers report and the current apps file on
//! every read, so it follows a recreated container, a new report and a reloaded file at once.

use std::collections::BTreeMap;

use headquarter_protocol::Source;
use uuid::Uuid;

use crate::domains::apps::entities::App;
use crate::domains::devices::LogKey;
use crate::domains::logs::{AppTags, LogMatch};

/// One container from a device's `containers.list` report.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Container {
    /// Docker or Podman.
    pub engine: Source,
    pub name: String,
    pub image: String,
    /// The engine's state, as `running` or `exited`.
    pub state: String,
    /// `None` when the agent could not read the count.
    pub restarts: Option<u32>,
    /// The `headquarter.app` label, or the repository of a host39 image.
    pub app: Option<String>,
}

impl Container {
    /// The container in one report row; `None` for a row without a known engine or a name.
    pub fn parse(row: &BTreeMap<String, String>) -> Option<Self> {
        let engine = Source::parse(row.get("engine")?)
            .filter(|engine| matches!(engine, Source::Docker | Source::Podman))?;
        let name = row.get("name").filter(|name| !name.is_empty())?.clone();
        let text = |column: &str| row.get(column).cloned().unwrap_or_default();
        Some(Self {
            engine,
            name,
            image: text("image"),
            state: text("state"),
            restarts: row.get("restarts").and_then(|count| count.parse().ok()),
            app: row.get("app").filter(|app| !app.is_empty()).cloned(),
        })
    }
}

/// What the hub knows of one device's containers.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Report {
    pub device: Uuid,
    pub device_name: String,
    /// `None` while the device reports no containers the hub may show: the owner does not share
    /// `containers.list`, the agent cannot read it, or no report came yet.
    pub containers: Option<Vec<Container>>,
}

/// Whether a linked container was found.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LinkStatus {
    Found,
    /// The device's report has no container of the configured engine and name.
    NotFound,
    /// The device reports no containers the hub may show, or it is not enrolled.
    Unknown,
}

/// One container an app runs in.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Link {
    pub device: Uuid,
    /// `None` for a configured device the hub does not know.
    pub device_name: Option<String>,
    /// The container as reported; `None` unless found.
    pub container: Option<Container>,
    pub status: LinkStatus,
}

/// A reported container that no app links to.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Detected {
    pub device: Uuid,
    pub device_name: String,
    pub container: Container,
}

/// Every app's links and the containers left over.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Links {
    /// By app key; an app without a link is left out.
    pub apps: BTreeMap<String, Vec<Link>>,
    pub detected: Vec<Detected>,
}

impl Links {
    /// Links `apps` to the containers in `reports`.
    pub fn resolve(apps: &[App], reports: &[Report]) -> Self {
        let tags = tags(apps);
        let mut links = Self::default();
        for app in apps {
            let Some(configured) = app.container() else {
                continue;
            };
            let report = reports
                .iter()
                .find(|report| report.device == configured.device);
            let found = report
                .and_then(|report| report.containers.as_ref())
                .map(|containers| {
                    containers.iter().find(|container| {
                        container.engine == configured.source && container.name == configured.name
                    })
                });
            let (container, status) = match found {
                Some(Some(container)) => (Some(container.clone()), LinkStatus::Found),
                Some(None) => (None, LinkStatus::NotFound),
                None => (None, LinkStatus::Unknown),
            };
            links.apps.entry(app.key.clone()).or_default().push(Link {
                device: configured.device,
                device_name: report.map(|report| report.device_name.clone()),
                container,
                status,
            });
        }
        for report in reports {
            for container in report.containers.iter().flatten() {
                let place = (report.device, container.engine, container.name.clone());
                if tags.containers.contains_key(&place) {
                    continue;
                }
                match container
                    .app
                    .as_ref()
                    .filter(|key| tags.labels.contains(*key))
                {
                    Some(key) => links.apps.entry(key.clone()).or_default().push(Link {
                        device: report.device,
                        device_name: Some(report.device_name.clone()),
                        container: Some(container.clone()),
                        status: LinkStatus::Found,
                    }),
                    None => links.detected.push(Detected {
                        device: report.device,
                        device_name: report.device_name.clone(),
                        container: container.clone(),
                    }),
                }
            }
        }
        links
    }

    pub fn of(&self, key: &str) -> &[Link] {
        self.apps.get(key).map_or(&[], Vec::as_slice)
    }
}

/// An app's configured container: its `logs` entry with a Docker or Podman source.
pub struct Configured<'a> {
    pub device: Uuid,
    pub source: Source,
    pub name: &'a str,
}

impl App {
    pub fn container(&self) -> Option<Configured<'_>> {
        self.logs
            .as_ref()
            .filter(|logs| matches!(logs.source, Source::Docker | Source::Podman))
            .map(|logs| Configured {
                device: logs.device,
                source: logs.source,
                name: &logs.name,
            })
    }

    /// The lines of the app's configured container.
    pub fn container_lines(&self) -> Option<LogMatch> {
        self.container().map(|configured| LogMatch {
            key: LogKey::Source(configured.source),
            name: Some(configured.name.to_owned()),
        })
    }
}

/// Which app each container's log lines belong to, for the log store.
pub fn tags(apps: &[App]) -> AppTags {
    let mut tags = AppTags::default();
    for app in apps {
        match app.container() {
            Some(container) => {
                tags.containers.insert(
                    (
                        container.device,
                        container.source,
                        container.name.to_owned(),
                    ),
                    app.key.clone(),
                );
            }
            None => {
                tags.labels.insert(app.key.clone());
            }
        }
    }
    tags
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domains::apps::entities::AppLogs;
    use crate::shared::types::Level;

    fn device(number: u128) -> Uuid {
        Uuid::from_u128(number)
    }

    fn app(key: &str, logs: Option<(Uuid, Source, &str)>) -> App {
        App {
            key: key.to_owned(),
            name: key.to_owned(),
            description: String::new(),
            address: "https://home.example".to_owned(),
            icon: None,
            access: Level::User,
            health: None,
            new_tab: false,
            logs: logs.map(|(device, source, name)| AppLogs {
                device,
                source,
                name: name.to_owned(),
                keep_days: None,
            }),
        }
    }

    fn container(name: &str, label: Option<&str>) -> Container {
        Container {
            engine: Source::Docker,
            name: name.to_owned(),
            image: format!("example/{name}:latest"),
            state: "running".to_owned(),
            restarts: Some(0),
            app: label.map(str::to_owned),
        }
    }

    fn report(number: u128, containers: Option<Vec<Container>>) -> Report {
        Report {
            device: device(number),
            device_name: format!("server-{number}"),
            containers,
        }
    }

    #[test]
    fn parses_report_rows() {
        let row = BTreeMap::from([
            ("engine".to_owned(), "podman".to_owned()),
            ("name".to_owned(), "wiki".to_owned()),
            ("state".to_owned(), "exited".to_owned()),
            ("restarts".to_owned(), "3".to_owned()),
        ]);
        let parsed = Container::parse(&row).expect("container");
        assert_eq!(parsed.engine, Source::Podman);
        assert_eq!(parsed.restarts, Some(3));
        assert_eq!(parsed.app, None);
        let journal = BTreeMap::from([
            ("engine".to_owned(), "journal".to_owned()),
            ("name".to_owned(), "wiki".to_owned()),
        ]);
        assert_eq!(Container::parse(&journal), None);
        assert_eq!(Container::parse(&BTreeMap::new()), None);
    }

    #[test]
    fn a_configured_container_comes_before_labels() {
        let apps = [app("media", Some((device(1), Source::Docker, "jellyfin")))];
        let reports = [report(
            1,
            Some(vec![
                container("jellyfin", Some("wiki")),
                container("jellyfin-cache", Some("media")),
            ]),
        )];
        let links = Links::resolve(&apps, &reports);
        let media = links.of("media");
        assert_eq!(media.len(), 1, "a label never adds to a configured app");
        assert_eq!(media[0].status, LinkStatus::Found);
        assert_eq!(
            media[0].container.as_ref().map(|found| found.name.as_str()),
            Some("jellyfin")
        );
        assert_eq!(media[0].device_name.as_deref(), Some("server-1"));
        assert_eq!(
            links
                .detected
                .iter()
                .map(|detected| detected.container.name.as_str())
                .collect::<Vec<_>>(),
            ["jellyfin-cache"],
            "a label naming a configured app links nothing"
        );
    }

    #[test]
    fn labels_link_apps_on_every_device() {
        let apps = [app("wiki", None), app("notes", None)];
        let reports = [
            report(1, Some(vec![container("wiki-1", Some("wiki"))])),
            report(2, Some(vec![container("wiki-2", Some("wiki"))])),
        ];
        let links = Links::resolve(&apps, &reports);
        assert_eq!(links.of("wiki").len(), 2);
        assert!(links.of("notes").is_empty(), "no label, no link");
        assert!(links.detected.is_empty());
    }

    #[test]
    fn names_never_link() {
        let apps = [app("wiki", None)];
        let links = Links::resolve(&apps, &[report(1, Some(vec![container("wiki", None)]))]);
        assert!(links.of("wiki").is_empty());
        assert_eq!(links.detected.len(), 1);
        assert_eq!(links.detected[0].device_name, "server-1");
    }

    #[test]
    fn a_recreated_container_keeps_its_link() {
        let apps = [app("media", Some((device(1), Source::Docker, "jellyfin")))];
        let before = Links::resolve(&apps, &[report(1, Some(vec![container("jellyfin", None)]))]);
        let mut recreated = container("jellyfin", None);
        recreated.image = "example/jellyfin:10.11".to_owned();
        recreated.restarts = None;
        let after = Links::resolve(&apps, &[report(1, Some(vec![recreated.clone()]))]);
        assert_eq!(before.of("media")[0].status, LinkStatus::Found);
        assert_eq!(after.of("media")[0].container, Some(recreated));
    }

    #[test]
    fn a_missing_or_hidden_container_says_why() {
        let apps = [
            app("media", Some((device(1), Source::Docker, "jellyfin"))),
            app("photos", Some((device(2), Source::Podman, "immich"))),
            app("gone", Some((device(3), Source::Docker, "old"))),
        ];
        let reports = [
            report(1, Some(vec![container("emby", None)])),
            report(2, None),
        ];
        let links = Links::resolve(&apps, &reports);
        assert_eq!(links.of("media")[0].status, LinkStatus::NotFound);
        assert_eq!(links.of("photos")[0].status, LinkStatus::Unknown);
        assert_eq!(
            links.of("photos")[0].device_name.as_deref(),
            Some("server-2")
        );
        assert_eq!(links.of("gone")[0].status, LinkStatus::Unknown);
        assert_eq!(links.of("gone")[0].device_name, None);
        assert_eq!(links.detected.len(), 1, "emby matches no app");
    }

    #[test]
    fn engines_must_match() {
        let apps = [app("media", Some((device(1), Source::Podman, "jellyfin")))];
        let links = Links::resolve(&apps, &[report(1, Some(vec![container("jellyfin", None)]))]);
        assert_eq!(links.of("media")[0].status, LinkStatus::NotFound);
    }

    #[test]
    fn tags_follow_the_same_order() {
        let apps = [
            app("media", Some((device(1), Source::Docker, "jellyfin"))),
            app("wiki", None),
            app("notes", Some((device(1), Source::Journal, "notes.service"))),
        ];
        let tags = tags(&apps);
        assert_eq!(
            tags.containers
                .get(&(device(1), Source::Docker, "jellyfin".to_owned())),
            Some(&"media".to_owned())
        );
        assert!(tags.labels.contains("wiki"));
        assert!(
            tags.labels.contains("notes"),
            "a journal source is no container"
        );
        assert!(!tags.labels.contains("media"));
    }
}
