//! Where apps run and their containers' logs (#99), for administrators: each app's links to the
//! Docker and Podman containers its devices report, the containers no app links to, and an app's
//! container lines. Only values the device's owner shares are used (ADR-010): a device whose
//! owner hides `containers.list` reports no containers here, and lines come only from container log
//! sources the owner shares now.

use std::collections::BTreeMap;
use std::sync::Arc;

use headquarter_protocol::{FieldId, Value};
use uuid::Uuid;

use crate::domains::apps::entities::{Container, Detected, Links, Report};
use crate::domains::apps::services::AppService;
use crate::domains::devices::{DeviceQuery, DeviceRepository};
use crate::domains::logs::{AppLines, DeviceLogs, LogRequest, LogService};
use crate::domains::telemetry::{Status, TelemetryRepository};
use crate::shared::errors::{DomainError, DomainResult};
use crate::shared::types::{Caller, Level, PaginationOptions};

/// Devices read per page.
const PAGE: u32 = 500;

#[derive(Clone)]
pub struct ContainerService {
    apps: AppService,
    devices: Arc<dyn DeviceRepository>,
    telemetry: Arc<dyn TelemetryRepository>,
    logs: LogService,
}

impl ContainerService {
    pub fn new(
        apps: AppService,
        devices: Arc<dyn DeviceRepository>,
        telemetry: Arc<dyn TelemetryRepository>,
        logs: LogService,
    ) -> Self {
        Self {
            apps,
            devices,
            telemetry,
            logs,
        }
    }

    /// Every app's links and the containers no app links to; administrators only.
    pub async fn links(&self, caller: &Caller) -> DomainResult<Links> {
        administrator(caller)?;
        let reports = self.reports().await?;
        Ok(Links::resolve(&self.apps.all(), &reports))
    }

    /// The reported containers that no app links to, for App Configuration; administrators only.
    /// They never become apps by themselves: the apps file stays the only source of apps.
    pub async fn detected(&self, caller: &Caller) -> DomainResult<Vec<Detected>> {
        let mut detected = self.links(caller).await?.detected;
        detected.sort_by(|left, right| {
            (&left.device_name, &left.container.name)
                .cmp(&(&right.device_name, &right.container.name))
        });
        Ok(detected)
    }

    /// The lines of the containers an app runs in, newest first. An app hidden from the caller
    /// does not exist for them; anyone but an administrator is refused.
    pub async fn logs(
        &self,
        caller: &Caller,
        key: &str,
        request: LogRequest,
    ) -> DomainResult<DeviceLogs> {
        let app = self.apps.find(caller, key)?;
        administrator(caller)?;
        let links = Links::resolve(&self.apps.all(), &self.reports().await?);
        let configured = app.container().map(|configured| configured.device);
        let mut devices: BTreeMap<Uuid, AppLines> = BTreeMap::new();
        for link in links.of(&app.key) {
            devices.entry(link.device).or_insert_with(|| AppLines {
                key: app.key.clone(),
                container: (configured == Some(link.device))
                    .then(|| app.container_lines())
                    .flatten(),
            });
        }
        self.logs.app(devices.into_iter().collect(), request).await
    }

    /// What the hub knows of each pending or active device's containers.
    async fn reports(&self) -> DomainResult<Vec<Report>> {
        let mut readings: BTreeMap<Uuid, Value> = self
            .telemetry
            .latest(FieldId::Containers)
            .await?
            .into_iter()
            .map(|(device, reading)| (device, reading.value))
            .collect();
        let mut reports = Vec::new();
        let mut offset = 0;
        loop {
            let page = self
                .devices
                .list(DeviceQuery {
                    owner: None,
                    archived: false,
                    page: PaginationOptions {
                        limit: PAGE,
                        offset,
                    },
                })
                .await?;
            let count = page.items.len();
            for device in page.items {
                let shared = Status::of(&device, FieldId::Containers) == Status::Shared;
                let containers = match readings.remove(&device.id) {
                    Some(Value::Records(rows)) if shared => {
                        Some(rows.iter().filter_map(Container::parse).collect())
                    }
                    _ => None,
                };
                reports.push(Report {
                    device: device.id,
                    device_name: device.name,
                    containers,
                });
            }
            if count < PAGE as usize {
                break;
            }
            offset += PAGE;
        }
        Ok(reports)
    }
}

fn administrator(caller: &Caller) -> DomainResult<()> {
    if caller.reaches(Level::Administrator) {
        Ok(())
    } else {
        Err(DomainError::forbidden(
            "Only administrators can see where apps run and read their logs.",
        ))
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use headquarter_protocol::{
        CapabilityId, DevicePolicy, KeyHash, Level as LogLevel, Line, Logs, Platform, Sample,
        Source, Token,
    };
    use jiff::SignedDuration;

    use super::*;
    use crate::domains::apps::entities::LinkStatus;
    use crate::domains::devices::{Device, DeviceService, Enroll, NewToken};
    use crate::domains::logs::{LogConfig, LogStatus};
    use crate::domains::telemetry::{FieldChange, SharingUpdate, TelemetryService};
    use crate::ports::clock::Clock;
    use crate::testing::{
        FixedClock, MemoryAccounts, MemoryApps, MemoryDevices, MemoryHubKeys, MemoryLogs,
    };

    struct Setup {
        containers: ContainerService,
        apps: AppService,
        logs: LogService,
        telemetry: TelemetryService,
        devices: DeviceService,
        repository: Arc<MemoryDevices>,
        clock: Arc<FixedClock>,
        admin: Caller,
        owner: Caller,
    }

    fn account(level: Level) -> Caller {
        Caller::Account {
            id: Uuid::now_v7(),
            level,
        }
    }

    fn setup(store: bool) -> Setup {
        let repository = Arc::new(MemoryDevices::default());
        let clock = Arc::new(FixedClock::new());
        let logs = LogService::new(
            repository.clone(),
            repository.clone(),
            store.then(|| Arc::new(MemoryLogs::default()) as Arc<_>),
            clock.clone(),
            LogConfig::default(),
        );
        let apps = AppService::new(
            Arc::new(MemoryApps::default()),
            clock.clone(),
            Some("/etc/headquarter/apps.yaml".to_owned()),
        );
        Setup {
            containers: ContainerService::new(
                apps.clone(),
                repository.clone(),
                repository.clone(),
                logs.clone(),
            ),
            apps,
            logs,
            telemetry: TelemetryService::new(
                repository.clone(),
                repository.clone(),
                clock.clone(),
                45,
            ),
            devices: DeviceService::new(
                repository.clone(),
                Arc::new(MemoryAccounts::default()),
                clock.clone(),
                Arc::new(MemoryHubKeys::new(KeyHash([3; 32]))),
            ),
            repository,
            clock,
            admin: account(Level::Administrator),
            owner: account(Level::User),
        }
    }

    impl Setup {
        /// An active Linux server owned by `owner` whose agent allows container reports and the
        /// fields in `fields`.
        async fn device(&self, name: &str, fields: &[FieldId]) -> Device {
            let (token, _): (Token, _) = self
                .devices
                .create_token(
                    &self.admin,
                    NewToken {
                        name: Some(name.to_owned()),
                        platform: Some(Platform::Linux),
                        owner: self.owner.id(),
                        require_approval: Some(false),
                        ..NewToken::default()
                    },
                )
                .await
                .expect("token");
            let mut allowed = BTreeSet::from([FieldId::Containers]);
            allowed.extend(fields.iter().copied());
            self.devices
                .enroll(Enroll {
                    message: headquarter_protocol::Enroll {
                        token: token.id,
                        secret: token.secret,
                        platform: Platform::Linux,
                        hostname: name.to_owned(),
                        agent: "0.1.0".to_owned(),
                        supported: BTreeSet::from([CapabilityId::AgentUpdate]),
                        policy: DevicePolicy {
                            fields: allowed,
                            ..Default::default()
                        },
                        sent: 0,
                    },
                    key: KeyHash([name.as_bytes()[0]; 32]),
                    address: None,
                })
                .await
                .expect("enrolled")
        }

        async fn share(&self, device: &Device, fields: &[FieldId]) {
            self.telemetry
                .share(
                    &self.owner,
                    device.id,
                    SharingUpdate {
                        fields: fields
                            .iter()
                            .map(|field| {
                                (
                                    field.id().to_owned(),
                                    FieldChange {
                                        shared: Some(true),
                                        ..FieldChange::default()
                                    },
                                )
                            })
                            .collect(),
                        ..SharingUpdate::default()
                    },
                )
                .await
                .expect("shared");
        }

        fn sent(&self) -> u64 {
            u64::try_from(self.clock.now().as_millisecond()).expect("positive")
        }

        /// Reports `containers` (name, label) as running Docker containers.
        async fn report(&self, device: &Device, containers: &[(&str, Option<&str>)]) {
            let rows = containers
                .iter()
                .map(|(name, label)| {
                    let mut row = BTreeMap::from([
                        ("engine".to_owned(), "docker".to_owned()),
                        ("name".to_owned(), (*name).to_owned()),
                        ("image".to_owned(), format!("example/{name}")),
                        ("state".to_owned(), "running".to_owned()),
                        ("restarts".to_owned(), "2".to_owned()),
                    ]);
                    if let Some(label) = label {
                        row.insert("app".to_owned(), (*label).to_owned());
                    }
                    row
                })
                .collect();
            let device = self
                .repository
                .get(device.id)
                .await
                .expect("get")
                .expect("device");
            let sample = Sample {
                time: self.sent(),
                values: BTreeMap::from([(FieldId::Containers, Value::Records(rows))]),
            };
            self.telemetry
                .ingest(device, vec![sample], self.sent())
                .await
                .expect("ingested");
        }

        async fn lines(&self, device: &Device, lines: &[(&str, Option<&str>, &str)]) {
            let device = self
                .repository
                .get(device.id)
                .await
                .expect("get")
                .expect("device");
            let now = self.sent();
            let batch = Logs {
                lines: lines
                    .iter()
                    .map(|(name, label, message)| Line {
                        time: now - 1_000,
                        level: LogLevel::Info,
                        source: Source::Docker,
                        name: (*name).to_owned(),
                        path: None,
                        message: (*message).to_owned(),
                        extra: label
                            .map(|label| BTreeMap::from([("app".to_owned(), label.to_owned())]))
                            .unwrap_or_default(),
                    })
                    .collect(),
                dropped: 0,
                sent: now,
            };
            self.logs
                .ingest(&device, batch, &self.apps.tags())
                .await
                .expect("ingest");
        }

        async fn load(&self, text: &str) {
            assert_eq!(self.apps.load(text).await.expect("load"), None);
        }
    }

    fn file(device: Uuid) -> String {
        format!(
            "apps:
  media:
    name: Media
    address: https://media.home.example
    access: administrators
    logs:
      device: {device}
      source: docker
      container: jellyfin
  wiki:
    name: Wiki
    address: https://wiki.home.example
  notes:
    name: Notes
    address: https://notes.home.example
    access: public
"
        )
    }

    #[tokio::test]
    async fn links_only_what_the_owner_shares() {
        let setup = setup(true);
        let nas = setup.device("nas", &[]).await;
        setup.load(&file(nas.id)).await;
        setup
            .report(
                &nas,
                &[
                    ("jellyfin", None),
                    ("wiki-1", Some("wiki")),
                    ("grafana", None),
                ],
            )
            .await;
        let links = setup.containers.links(&setup.admin).await.expect("links");
        assert_eq!(
            links.of("media")[0].status,
            LinkStatus::Unknown,
            "not shared yet"
        );
        assert!(links.of("wiki").is_empty());

        setup.share(&nas, &[FieldId::Containers]).await;
        setup
            .report(
                &nas,
                &[
                    ("jellyfin", None),
                    ("wiki-1", Some("wiki")),
                    ("grafana", None),
                ],
            )
            .await;
        let links = setup.containers.links(&setup.admin).await.expect("links");
        let media = &links.of("media")[0];
        assert_eq!(media.status, LinkStatus::Found);
        assert_eq!(media.device_name.as_deref(), Some("nas"));
        assert_eq!(
            media.container.as_ref().and_then(|found| found.restarts),
            Some(2)
        );
        assert_eq!(links.of("wiki").len(), 1);
        let detected = setup
            .containers
            .detected(&setup.admin)
            .await
            .expect("detected");
        assert_eq!(detected.len(), 1);
        assert_eq!(detected[0].container.name, "grafana");
    }

    #[tokio::test]
    async fn only_administrators_see_links_and_logs() {
        let setup = setup(true);
        let nas = setup.device("nas", &[]).await;
        setup.load(&file(nas.id)).await;
        let manager = account(Level::Manager);
        for caller in [&manager, &setup.owner, &Caller::Guest] {
            assert!(matches!(
                setup.containers.links(caller).await,
                Err(DomainError::Forbidden { .. })
            ));
            assert!(matches!(
                setup.containers.detected(caller).await,
                Err(DomainError::Forbidden { .. })
            ));
        }
        assert!(matches!(
            setup
                .containers
                .logs(&manager, "notes", LogRequest::default())
                .await,
            Err(DomainError::Forbidden { .. })
        ));
        assert!(
            matches!(
                setup
                    .containers
                    .logs(&manager, "media", LogRequest::default())
                    .await,
                Err(DomainError::EntityNotFound { .. })
            ),
            "an app hidden by its access level does not exist"
        );
    }

    #[tokio::test]
    async fn app_logs_follow_the_link_and_say_why_they_are_empty() {
        let setup = setup(true);
        let nas = setup.device("nas", &[FieldId::DockerLogs]).await;
        setup.load(&file(nas.id)).await;
        let read = |key: &'static str| {
            let containers = setup.containers.clone();
            let admin = setup.admin;
            async move {
                containers
                    .logs(&admin, key, LogRequest::default())
                    .await
                    .expect("logs")
            }
        };
        assert_eq!(read("notes").await.status, LogStatus::NotLinked);
        assert_eq!(read("media").await.status, LogStatus::NotShared);

        setup
            .share(&nas, &[FieldId::Containers, FieldId::DockerLogs])
            .await;
        setup
            .report(&nas, &[("jellyfin", None), ("wiki-1", Some("wiki"))])
            .await;
        setup
            .lines(
                &nas,
                &[
                    ("jellyfin", Some("wiki"), "media started"),
                    ("wiki-1", Some("wiki"), "wiki started"),
                    ("grafana", Some("grafana"), "grafana started"),
                ],
            )
            .await;
        let media = read("media").await;
        assert_eq!(media.status, LogStatus::Collecting);
        assert_eq!(
            media
                .lines
                .iter()
                .map(|line| line.message.as_str())
                .collect::<Vec<_>>(),
            ["media started"]
        );
        assert_eq!(
            media.lines[0].extra["app"], "media",
            "the configured app wins"
        );
        let wiki = read("wiki").await;
        assert_eq!(
            wiki.lines
                .iter()
                .map(|line| line.message.as_str())
                .collect::<Vec<_>>(),
            ["wiki started"]
        );

        setup.clock.advance(SignedDuration::from_mins(1));
        let other = setup.device("pi", &[]).await;
        setup.share(&other, &[FieldId::Containers]).await;
        setup.report(&other, &[("wiki-2", Some("wiki"))]).await;
        assert_eq!(
            read("wiki").await.status,
            LogStatus::Collecting,
            "one collecting device is enough"
        );
    }

    #[tokio::test]
    async fn logs_off_without_a_store_or_a_container_source() {
        let off = setup(false);
        let nas = off.device("nas", &[]).await;
        off.load(&file(nas.id)).await;
        let logs = off
            .containers
            .logs(&off.admin, "media", LogRequest::default())
            .await
            .expect("logs");
        assert_eq!(logs.status, LogStatus::Off);

        let on = setup(true);
        let nas = on.device("nas", &[]).await;
        on.load(&file(nas.id)).await;
        let logs = on
            .containers
            .logs(&on.admin, "media", LogRequest::default())
            .await
            .expect("logs");
        assert_eq!(logs.status, LogStatus::SourceOff);
    }
}
