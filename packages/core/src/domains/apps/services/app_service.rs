//! App use cases (#35, #39, #46): loading the apps file, listing the apps each person may see with
//! their health and pins, the administrators' App Configuration, and the apps' log retention.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::{Arc, RwLock};

use serde_json::json;
use uuid::Uuid;

use crate::domains::apps::entities::{App, AppFile, FileError, Health, Icon, Probe, parse, tags};
use crate::domains::apps::repositories::{AppRepository, PinEnvelope, PinPreference};
use crate::domains::devices::{Audit, AuditAction};
use crate::domains::logs::{AppRetention, AppTags};
use crate::ports::clock::Clock;
use crate::shared::errors::{DomainError, DomainResult};
use crate::shared::types::{Caller, Level};

/// An app as one caller sees it.
#[derive(Clone, Debug, PartialEq)]
pub struct AppView {
    pub app: App,
    /// `None` while the check is off or has not run yet.
    pub health: Option<Health>,
    pub pinned: bool,
}

/// App Configuration (#39): every app and the state of the file.
#[derive(Clone, Debug, PartialEq)]
pub struct Configuration {
    pub file: AppFile,
    pub apps: Vec<AppView>,
}

#[derive(Default)]
struct State {
    /// The last good list, sorted by name.
    apps: Vec<App>,
    file: AppFile,
    health: HashMap<String, Health>,
}

#[derive(Clone)]
pub struct AppService {
    repository: Arc<dyn AppRepository>,
    clock: Arc<dyn Clock>,
    state: Arc<RwLock<State>>,
}

impl AppService {
    /// `path` is the apps file, or `None` when the hub has none and lists no apps.
    pub fn new(
        repository: Arc<dyn AppRepository>,
        clock: Arc<dyn Clock>,
        path: Option<String>,
    ) -> Self {
        let state = State {
            file: AppFile {
                path,
                ..AppFile::default()
            },
            ..State::default()
        };
        Self {
            repository,
            clock,
            state: Arc::new(RwLock::new(state)),
        }
    }

    /// Loads the apps in `text`, the file's new contents. Each app whose access level differs
    /// from the last good load, also across restarts, gets an Activity log entry. On a file error
    /// the hub keeps the last good list, records the error and returns it.
    pub async fn load(&self, text: &str) -> DomainResult<Option<FileError>> {
        let apps = match parse(text) {
            Ok(apps) => apps,
            Err(error) => {
                self.fail(error.clone())?;
                return Ok(Some(error));
            }
        };
        let now = self.clock.now();
        let previous = self.repository.levels().await?;
        let levels: BTreeMap<String, Level> = apps
            .iter()
            .map(|app| (app.key.clone(), app.access))
            .collect();
        let audits: Vec<Audit> = apps
            .iter()
            .filter_map(|app| {
                let from = *previous.get(&app.key)?;
                (from != app.access).then(|| {
                    Audit::new(
                        now,
                        None,
                        None,
                        AuditAction::AppAccessChanged,
                        json!({ "app": app.key, "from": from.id(), "to": app.access.id() }),
                    )
                })
            })
            .collect();
        if levels != previous {
            self.repository.save_levels(&levels, &audits).await?;
        }
        let mut state = self.write()?;
        state.health.retain(|key, _| {
            apps.iter()
                .any(|app| app.key == *key && app.health.is_some())
        });
        state.apps = apps;
        state.file.loaded = Some(now);
        state.file.error = None;
        Ok(None)
    }

    /// Records that the file could not be read; the last good list stays.
    pub fn fail(&self, error: FileError) -> DomainResult<()> {
        self.write()?.file.error = Some(error);
        Ok(())
    }

    pub fn path(&self) -> Option<String> {
        self.read().ok()?.file.path.clone()
    }

    /// The apps the caller may see, sorted by name; nothing about the others.
    pub async fn list(&self, caller: &Caller) -> DomainResult<Vec<AppView>> {
        let pins = self.pins(caller).await?;
        let state = self.read()?;
        Ok(state
            .apps
            .iter()
            .filter(|app| app.visible_to(caller))
            .map(|app| view(&state, app, &pins))
            .collect())
    }

    /// One app; an app the caller may not see does not exist for them.
    pub async fn get(&self, caller: &Caller, key: &str) -> DomainResult<AppView> {
        let pins = self.pins(caller).await?;
        let state = self.read()?;
        let app = visible(&state, caller, key)?;
        Ok(view(&state, app, &pins))
    }

    /// One app the caller may see, as the file defines it.
    pub fn find(&self, caller: &Caller, key: &str) -> DomainResult<App> {
        visible(&*self.read()?, caller, key).cloned()
    }

    /// Every app of the last good load, sorted by name.
    pub fn all(&self) -> Vec<App> {
        self.read()
            .map(|state| state.apps.clone())
            .unwrap_or_default()
    }

    /// Which app each container's log lines belong to (#99).
    pub fn tags(&self) -> AppTags {
        self.read()
            .map(|state| tags(&state.apps))
            .unwrap_or_default()
    }

    /// The path of the app's icon file, for an app the caller may see.
    pub fn icon(&self, caller: &Caller, key: &str) -> DomainResult<String> {
        let state = self.read()?;
        match &visible(&state, caller, key)?.icon {
            Some(Icon::File(path)) => Ok(path.clone()),
            _ => Err(DomainError::not_found("Icon file", key)),
        }
    }

    /// Pins an app the caller may see; signed-in people only.
    pub async fn pin(&self, caller: &Caller, key: &str) -> DomainResult<AppView> {
        let account = signed_in(caller)?;
        visible(&*self.read()?, caller, key)?;
        self.repository.pin(account, key, self.clock.now()).await?;
        self.get(caller, key).await
    }

    pub async fn unpin(&self, caller: &Caller, key: &str) -> DomainResult<AppView> {
        let account = signed_in(caller)?;
        visible(&*self.read()?, caller, key)?;
        self.repository.unpin(account, key).await?;
        self.get(caller, key).await
    }

    pub async fn pin_preference(&self, account: Uuid) -> DomainResult<PinPreference> {
        self.repository.pin_preference(account).await
    }

    pub async fn save_pin_envelope(
        &self,
        account: Uuid,
        expected: i64,
        encrypted: bool,
        envelope: &PinEnvelope,
    ) -> DomainResult<Option<i64>> {
        self.repository
            .save_pin_envelope(account, expected, encrypted, envelope)
            .await
    }

    pub async fn finish_pin_migration(
        &self,
        account: Uuid,
        expected: i64,
        kid: &str,
        epoch: i64,
    ) -> DomainResult<bool> {
        self.repository
            .finish_pin_migration(account, expected, kid, epoch)
            .await
    }

    /// App Configuration: administrators only.
    pub async fn configuration(&self, caller: &Caller) -> DomainResult<Configuration> {
        if !caller.reaches(Level::Administrator) {
            return Err(DomainError::forbidden(
                "Only administrators can see the App Configuration.",
            ));
        }
        let apps = self.list(caller).await?;
        let file = self.read()?.file.clone();
        Ok(Configuration { file, apps })
    }

    /// The apps whose health the hub checks: key and URL.
    pub fn checks(&self) -> Vec<(String, String)> {
        self.read()
            .map(|state| {
                state
                    .apps
                    .iter()
                    .filter_map(|app| Some((app.key.clone(), app.health_url()?)))
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Records a health check's answer for an app that still has its check.
    pub fn record(&self, key: &str, probe: Probe) -> DomainResult<()> {
        let health = Health::judge(probe, self.clock.now());
        let mut state = self.write()?;
        if state
            .apps
            .iter()
            .any(|app| app.key == key && app.health.is_some())
        {
            state.health.insert(key.to_owned(), health);
        }
        Ok(())
    }

    /// The apps whose `keep_days` override their device's log retention.
    pub fn retention(&self) -> Vec<AppRetention> {
        self.read()
            .map(|state| {
                state
                    .apps
                    .iter()
                    .filter_map(|app| {
                        let logs = app.logs.as_ref()?;
                        Some(AppRetention {
                            device: logs.device,
                            lines: logs.lines(),
                            days: logs.keep_days?,
                        })
                    })
                    .collect()
            })
            .unwrap_or_default()
    }

    async fn pins(&self, caller: &Caller) -> DomainResult<BTreeSet<String>> {
        match caller.id() {
            Some(account) => self.repository.pins(account).await,
            None => Ok(BTreeSet::new()),
        }
    }

    fn read(&self) -> DomainResult<std::sync::RwLockReadGuard<'_, State>> {
        self.state
            .read()
            .map_err(|_| DomainError::internal("apps.state.lock", "poisoned"))
    }

    fn write(&self) -> DomainResult<std::sync::RwLockWriteGuard<'_, State>> {
        self.state
            .write()
            .map_err(|_| DomainError::internal("apps.state.lock", "poisoned"))
    }
}

fn view(state: &State, app: &App, pins: &BTreeSet<String>) -> AppView {
    AppView {
        app: app.clone(),
        health: state.health.get(&app.key).cloned(),
        pinned: pins.contains(&app.key),
    }
}

fn visible<'a>(state: &'a State, caller: &Caller, key: &str) -> DomainResult<&'a App> {
    state
        .apps
        .iter()
        .find(|app| app.key == key && app.visible_to(caller))
        .ok_or_else(|| DomainError::not_found("App", key))
}

fn signed_in(caller: &Caller) -> DomainResult<Uuid> {
    caller
        .id()
        .ok_or_else(|| DomainError::forbidden("Sign in to pin apps."))
}

#[cfg(test)]
mod tests {
    use jiff::SignedDuration;

    use super::*;
    use crate::domains::apps::entities::HealthStatus;
    use crate::testing::{FixedClock, MemoryApps};

    const FILE: &str = "apps:
  wiki:
    name: Wiki
    address: https://wiki.home.example
    access: public
  grafana:
    name: Grafana
    address: https://grafana.home.example
    icon: /etc/headquarter/icons/grafana.svg
    access: managers
    health: /api/health
  vault:
    name: Vaultwarden
    address: https://vault.home.example
    access: administrators
    logs:
      device: 01937c1e-0000-7000-8000-000000000001
      source: docker
      container: vaultwarden
      keep_days: 7
  notes:
    name: Notes
    address: https://notes.home.example
";

    struct Setup {
        apps: AppService,
        repository: Arc<MemoryApps>,
        clock: Arc<FixedClock>,
    }

    fn setup() -> Setup {
        let repository = Arc::new(MemoryApps::default());
        let clock = Arc::new(FixedClock::new());
        Setup {
            apps: AppService::new(
                repository.clone(),
                clock.clone(),
                Some("/etc/headquarter/apps.yaml".to_owned()),
            ),
            repository,
            clock,
        }
    }

    fn account(level: Level) -> Caller {
        Caller::Account {
            id: Uuid::now_v7(),
            level,
        }
    }

    async fn keys(apps: &AppService, caller: &Caller) -> Vec<String> {
        apps.list(caller)
            .await
            .expect("list")
            .into_iter()
            .map(|view| view.app.key)
            .collect()
    }

    #[tokio::test]
    async fn each_level_lists_only_its_apps() {
        let setup = setup();
        assert_eq!(setup.apps.load(FILE).await.expect("load"), None);
        assert_eq!(keys(&setup.apps, &Caller::Guest).await, ["wiki"]);
        assert_eq!(
            keys(&setup.apps, &account(Level::User)).await,
            ["notes", "wiki"]
        );
        assert_eq!(
            keys(&setup.apps, &account(Level::Manager)).await,
            ["grafana", "notes", "wiki"]
        );
        assert_eq!(
            keys(&setup.apps, &account(Level::Administrator)).await,
            ["grafana", "notes", "vault", "wiki"]
        );
        let hidden = setup
            .apps
            .get(&account(Level::User), "grafana")
            .await
            .expect_err("hidden");
        assert_eq!(hidden.code(), "ENTITY_NOT_FOUND");
        assert!(setup.apps.icon(&account(Level::User), "grafana").is_err());
        assert_eq!(
            setup
                .apps
                .icon(&account(Level::Manager), "grafana")
                .expect("icon"),
            "/etc/headquarter/icons/grafana.svg"
        );
    }

    #[tokio::test]
    async fn a_bad_file_keeps_the_last_good_list() {
        let setup = setup();
        setup.apps.load(FILE).await.expect("load");
        let error = setup
            .apps
            .load("apps:\n  wiki:\n    name: Wiki\n")
            .await
            .expect("load")
            .expect("file error");
        assert!(error.line.is_some(), "{error:?}");
        let admin = account(Level::Administrator);
        let configuration = setup.apps.configuration(&admin).await.expect("config");
        assert_eq!(configuration.apps.len(), 4);
        assert_eq!(configuration.file.error, Some(error));
        assert_eq!(
            configuration.file.path.as_deref(),
            Some("/etc/headquarter/apps.yaml")
        );
        setup.apps.load(FILE).await.expect("load");
        let configuration = setup.apps.configuration(&admin).await.expect("config");
        assert_eq!(configuration.file.error, None);
        assert!(
            setup
                .apps
                .configuration(&account(Level::Manager))
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn access_changes_are_audited_across_restarts() {
        let setup = setup();
        setup.apps.load(FILE).await.expect("load");
        assert!(setup.repository.audits().is_empty(), "the first load");
        let restarted = AppService::new(setup.repository.clone(), setup.clock.clone(), None);
        restarted
            .load(&FILE.replace("access: managers", "access: public"))
            .await
            .expect("reload");
        let audits = setup.repository.audits();
        assert_eq!(audits.len(), 1);
        assert_eq!(audits[0].action, AuditAction::AppAccessChanged);
        assert_eq!(
            audits[0].details,
            json!({ "app": "grafana", "from": "managers", "to": "public" })
        );
        assert_eq!(
            keys(&restarted, &Caller::Guest).await,
            ["grafana", "wiki"],
            "no restart needed"
        );
    }

    #[tokio::test]
    async fn pins_are_per_person_and_only_for_visible_apps() {
        let setup = setup();
        setup.apps.load(FILE).await.expect("load");
        let user = account(Level::User);
        assert!(setup.apps.pin(&user, "notes").await.expect("pin").pinned);
        assert!(setup.apps.pin(&user, "grafana").await.is_err());
        assert!(setup.apps.pin(&Caller::Guest, "wiki").await.is_err());
        let other = account(Level::User);
        let pinned = |views: Vec<AppView>| -> Vec<String> {
            views
                .into_iter()
                .filter(|view| view.pinned)
                .map(|view| view.app.key)
                .collect()
        };
        assert_eq!(
            pinned(setup.apps.list(&user).await.expect("list")),
            ["notes"]
        );
        assert!(pinned(setup.apps.list(&other).await.expect("list")).is_empty());
        assert!(
            !setup
                .apps
                .unpin(&user, "notes")
                .await
                .expect("unpin")
                .pinned
        );
    }

    #[tokio::test]
    async fn records_health_and_retention() {
        let setup = setup();
        setup.apps.load(FILE).await.expect("load");
        assert_eq!(
            setup.apps.checks(),
            [(
                "grafana".to_owned(),
                "https://grafana.home.example/api/health".to_owned()
            )]
        );
        setup.clock.advance(SignedDuration::from_secs(30));
        setup
            .apps
            .record(
                "grafana",
                Probe {
                    code: Some(200),
                    millis: 12,
                    error: None,
                },
            )
            .expect("record");
        setup
            .apps
            .record(
                "wiki",
                Probe {
                    code: None,
                    millis: 0,
                    error: None,
                },
            )
            .expect("record");
        let admin = account(Level::Administrator);
        let grafana = setup.apps.get(&admin, "grafana").await.expect("get");
        assert_eq!(
            grafana.health.map(|health| health.status),
            Some(HealthStatus::Up)
        );
        let wiki = setup.apps.get(&admin, "wiki").await.expect("get");
        assert_eq!(wiki.health, None, "its check is off");
        let retention = setup.apps.retention();
        assert_eq!(retention.len(), 1);
        assert_eq!(retention[0].days, 7);
        assert_eq!(retention[0].lines.name.as_deref(), Some("vaultwarden"));
    }
}
