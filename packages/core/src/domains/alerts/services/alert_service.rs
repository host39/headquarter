//! Alert use cases (#167): evaluating the rules, telling the channels, the list people see,
//! acknowledging and silencing.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use headquarter_protocol::{FieldId, Value};
use jiff::{SignedDuration, Timestamp};
use serde_json::json;
use uuid::Uuid;

use crate::domains::alerts::entities::{
    Alert, Check, Finding, Notice, Outcome, Progress, Resolution, Rule, RulesFile, Silence,
    defaults, parse, user_service_manager,
};
use crate::domains::alerts::repositories::{AlertQuery, AlertRepository};
use crate::domains::alerts::services::digest::{News, digest};
use crate::domains::apps::FileError;
use crate::domains::devices::{
    Audit, AuditAction, Device, DeviceQuery, DeviceRepository, DeviceState,
};
use crate::domains::telemetry::{Reading, Status, TelemetryRepository};
use crate::ports::clock::Clock;
use crate::ports::notifier::{Message, Notifier};
use crate::shared::errors::{DomainError, DomainResult};
use crate::shared::types::{Caller, Level, PaginatedResult, PaginationOptions};

/// How long an alert that ended stays in the history.
const HISTORY: SignedDuration = SignedDuration::from_hours(24 * 90);

/// An open alert nobody acknowledged is told again after this long.
const REMINDER: SignedDuration = SignedDuration::from_hours(24);

/// A channel that was down longer than this no longer hears what ended meanwhile.
const LATE: SignedDuration = SignedDuration::from_hours(24);

/// Most minutes between two tries of a channel that fails.
const MAX_RETRY: i64 = 30;

/// The longest silence: a year.
const MAX_SILENCE: u32 = 365 * 24 * 60;

const PAGE: u32 = 100;

fn service_manager(instance: &str) -> &str {
    instance
        .split_once('/')
        .map_or("system", |(manager, _)| manager)
}

/// Legacy readings always cover the system manager. For user managers, absence means unknown
/// unless the publisher says that it read a complete snapshot.
fn covered_service_managers(value: &Value) -> BTreeSet<String> {
    let mut covered = BTreeSet::from(["system".to_owned()]);
    let Value::Records(rows) = value else {
        return covered;
    };
    for row in rows.iter().filter(|row| !row.contains_key("name")) {
        let Some(manager) = row.get("manager") else {
            continue;
        };
        if row.get("state").is_some_and(|state| state == "observed")
            && user_service_manager(manager)
        {
            covered.insert(manager.clone());
        }
    }
    for row in rows.iter().filter(|row| !row.contains_key("name")) {
        if let Some(manager) = row.get("manager")
            && row.get("state").is_some_and(|state| state == "unavailable")
        {
            covered.remove(manager);
        }
    }
    covered
}

/// An alert as one caller sees it.
#[derive(Clone, Debug, PartialEq)]
pub struct AlertView {
    pub alert: Alert,
    pub device_name: String,
    /// Open, and its messages are held back now.
    pub silenced: bool,
}

/// The rules in force, where they came from, and the channels that are set up.
#[derive(Clone, Debug, PartialEq)]
pub struct RulesView {
    pub file: RulesFile,
    pub rules: Vec<Rule>,
    pub channels: Vec<&'static str>,
}

/// Input of [`AlertService::silence`].
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct NewSilence {
    pub device: Option<Uuid>,
    pub rule: Option<String>,
    pub minutes: u32,
}

/// A rule, a device and an instance of the rule's field.
type Key = (String, Uuid, String);

#[derive(Default)]
struct State {
    rules: Vec<Rule>,
    file: RulesFile,
    progress: HashMap<Key, Progress>,
    /// The last complete reading each rule saw of each device and source.
    seen: HashMap<Key, Timestamp>,
    /// Channels that fail: how often, and when to try again.
    retries: HashMap<&'static str, (u32, Timestamp)>,
}

#[derive(Clone)]
pub struct AlertService {
    repository: Arc<dyn AlertRepository>,
    devices: Arc<dyn DeviceRepository>,
    telemetry: Arc<dyn TelemetryRepository>,
    clock: Arc<dyn Clock>,
    channels: Vec<Arc<dyn Notifier>>,
    /// The hub's long poll wait, for [`Device::online`].
    wait: u32,
    /// Devices could not reach the hub before it ran.
    started: Timestamp,
    state: Arc<Mutex<State>>,
}

impl AlertService {
    /// `path` is the rules file, or `None` when only the built-in rules apply.
    pub fn new(
        repository: Arc<dyn AlertRepository>,
        devices: Arc<dyn DeviceRepository>,
        telemetry: Arc<dyn TelemetryRepository>,
        clock: Arc<dyn Clock>,
        channels: Vec<Arc<dyn Notifier>>,
        wait: u32,
        path: Option<String>,
    ) -> Self {
        let state = State {
            rules: defaults(),
            file: RulesFile {
                path,
                ..RulesFile::default()
            },
            ..State::default()
        };
        Self {
            repository,
            devices,
            telemetry,
            started: clock.now(),
            clock,
            channels,
            wait,
            state: Arc::new(Mutex::new(state)),
        }
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Loads the rules file's new contents, or records why it could not be read. The last good
    /// rules stay on an error, which is returned.
    pub fn load(&self, text: Result<&str, FileError>) -> Option<FileError> {
        let rules = text.and_then(parse);
        let now = self.clock.now();
        let mut state = self.state();
        match rules {
            Ok(rules) => {
                state.rules = rules;
                state.file.loaded = Some(now);
                state.file.error = None;
            }
            Err(error) => state.file.error = Some(error),
        }
        state.file.error.clone()
    }

    /// Judges the latest readings by every rule: raises alerts, and ends those that are over or
    /// that nobody watches any more. Run once a minute.
    pub async fn evaluate(&self) -> DomainResult<()> {
        let now = self.clock.now();
        let rules: Vec<Rule> = self.state().rules.clone();
        let devices = self.active().await?;
        let fields: BTreeSet<FieldId> = rules
            .iter()
            .filter(|rule| rule.enabled)
            .filter_map(|rule| rule.check.field())
            .collect();
        let mut readings: HashMap<(Uuid, FieldId), Reading> = HashMap::new();
        for field in fields {
            for (device, reading) in self.telemetry.latest(field).await? {
                readings.insert((device, field), reading);
            }
        }
        let mut open: HashMap<Key, Uuid> = self
            .repository
            .open()
            .await?
            .into_iter()
            .map(|alert| ((alert.rule, alert.device, alert.instance), alert.id))
            .collect();

        let mut watched = HashSet::new();
        for device in &devices {
            for rule in rules.iter().filter(|rule| rule.watches(device.id)) {
                let reading = match rule.check {
                    Check::Offline { portable } if portable != runs_on_battery(device) => continue,
                    Check::Offline { .. } => Some((self.contact(device, rule, now), now, None)),
                    _ => {
                        let Some(field) = rule.check.field() else {
                            continue;
                        };
                        if Status::of(device, field) != Status::Shared {
                            continue;
                        }
                        // An old reading says nothing about now: alerts stay as they are.
                        readings
                            .get(&(device.id, field))
                            .filter(|reading| !device.stale(reading.sampled_at, now))
                            .map(|reading| {
                                let managers = (field == FieldId::Services)
                                    .then(|| covered_service_managers(&reading.value));
                                (
                                    rule.check.findings(&reading.value),
                                    reading.sampled_at,
                                    managers,
                                )
                            })
                    }
                };
                watched.insert((rule.key.clone(), device.id));
                if let Some((findings, at, managers)) = reading {
                    self.judge(rule, device, findings, at, managers.as_ref(), &mut open)
                        .await?;
                }
            }
        }
        for ((rule, device, instance), id) in open {
            let kept = watched.contains(&(rule.clone(), device))
                && rules
                    .iter()
                    .any(|entry| entry.key == rule && entry.includes(&instance));
            if !kept {
                self.repository
                    .resolve(id, now, Resolution::Unwatched)
                    .await?;
            }
        }
        {
            let mut state = self.state();
            state
                .progress
                .retain(|(rule, device, _), _| watched.contains(&(rule.clone(), *device)));
            state
                .seen
                .retain(|(rule, device, _), _| watched.contains(&(rule.clone(), *device)));
        }
        self.repository.expire_alerts(now - HISTORY).await?;
        Ok(())
    }

    /// Whether `device` made no contact for the rule's minutes. The hub cannot tell for the time
    /// it did not run itself.
    fn contact(&self, device: &Device, rule: &Rule, now: Timestamp) -> BTreeMap<String, Finding> {
        let since = device.last_seen_at.max(self.started);
        let limit = SignedDuration::from_mins(i64::from(rule.minutes));
        let gone = !device.online(now, self.wait) && now.duration_since(since) >= limit;
        let finding = if gone {
            let last = device.last_seen_at.strftime("%Y-%m-%d %H:%M UTC");
            Finding::Wrong(format!("Stopped reporting, last contact {last}"))
        } else if device.online(now, self.wait) {
            Finding::Fine
        } else {
            // Neither known to be gone nor back.
            return BTreeMap::new();
        };
        BTreeMap::from([(String::new(), finding)])
    }

    /// Judges one reading by one rule, taking the alerts it ends out of `open`.
    async fn judge(
        &self,
        rule: &Rule,
        device: &Device,
        mut findings: BTreeMap<String, Finding>,
        at: Timestamp,
        managers: Option<&BTreeSet<String>>,
        open: &mut HashMap<Key, Uuid>,
    ) -> DomainResult<()> {
        let offline = matches!(rule.check, Check::Offline { .. });
        if offline && findings.is_empty() {
            return Ok(());
        }
        findings.retain(|instance, _| rule.includes(instance));
        // An alert whose instance is missing from the reading goes on being judged.
        let missing: BTreeSet<String> = open
            .keys()
            .filter(|(key, id, instance)| {
                *key == rule.key && *id == device.id && rule.includes(instance)
            })
            .map(|(_, _, instance)| instance.clone())
            .filter(|instance| !findings.contains_key(instance))
            .filter(|instance| {
                managers.is_none_or(|managers| managers.contains(service_manager(instance)))
            })
            .collect();
        for instance in &missing {
            let finding = match rule.check {
                Check::Restarts { .. } => Finding::Count(0),
                _ => Finding::Fine,
            };
            findings.insert(instance.clone(), finding);
        }
        let outcomes = self.weigh(rule, device, findings, at, managers, open);
        for (instance, outcome) in outcomes {
            let key = (rule.key.clone(), device.id, instance);
            match outcome {
                Outcome::Raise(summary) if !open.contains_key(&key) => {
                    let alert = Alert {
                        id: Uuid::now_v7(),
                        rule: rule.key.clone(),
                        severity: rule.severity,
                        device: device.id,
                        field: rule.check.field(),
                        instance: key.2,
                        summary,
                        fired_at: self.clock.now(),
                        acknowledged_at: None,
                        acknowledged_by: None,
                        resolved_at: None,
                        resolution: None,
                    };
                    // Not stored when the device just changed: the next run judges it again.
                    self.repository.raise(&alert, device.revision).await?;
                }
                Outcome::Calm => {
                    if let Some(id) = open.remove(&key) {
                        let resolution =
                            if missing.contains(&key.2) && !rule.check.missing_is_well() {
                                Resolution::Unwatched
                            } else {
                                Resolution::Recovered
                            };
                        self.repository
                            .resolve(id, self.clock.now(), resolution)
                            .await?;
                    }
                }
                Outcome::Raise(_) | Outcome::Wait => {}
            }
        }
        Ok(())
    }

    /// Adds `findings` to what is known of each instance.
    fn weigh(
        &self,
        rule: &Rule,
        device: &Device,
        findings: BTreeMap<String, Finding>,
        at: Timestamp,
        managers: Option<&BTreeSet<String>>,
        open: &HashMap<Key, Uuid>,
    ) -> Vec<(String, Outcome)> {
        // Offline is measured from the last contact, not from readings.
        let (minutes, gap) = match rule.check {
            Check::Offline { .. } => (0, SignedDuration::MAX),
            _ => (
                rule.minutes,
                SignedDuration::from_secs(2 * i64::from(device.report_interval())),
            ),
        };
        let mut state = self.state();
        let State { progress, seen, .. } = &mut *state;
        let mut before = BTreeMap::new();
        if let Some(managers) = managers {
            seen.retain(|(key, id, manager), _| {
                *key != rule.key || *id != device.id || managers.contains(manager)
            });
            for manager in managers {
                if let Some(at) = seen.insert((rule.key.clone(), device.id, manager.clone()), at) {
                    before.insert(manager.as_str(), at);
                }
            }
        } else if let Some(at) = seen.insert((rule.key.clone(), device.id, String::new()), at) {
            before.insert("", at);
        }
        progress.retain(|(key, id, instance), _| {
            *key != rule.key || *id != device.id || findings.contains_key(instance)
        });
        let mut outcomes = Vec::new();
        for (instance, finding) in findings {
            let key = (rule.key.clone(), device.id, instance.clone());
            // Nothing to remember of an instance that is well.
            if finding == Finding::Fine && !open.contains_key(&key) {
                progress.remove(&key);
                continue;
            }
            let source = if managers.is_some() {
                service_manager(&instance)
            } else {
                ""
            };
            let entry = progress
                .entry(key)
                .or_insert_with(|| match before.get(source).copied() {
                    Some(before) if before < at && at.duration_since(before) <= gap => {
                        Progress::unlisted(before)
                    }
                    _ => Progress::default(),
                });
            let outcome = entry.read(&rule.check, minutes, &instance, finding, at, gap);
            outcomes.push((instance, outcome));
        }
        outcomes
    }

    /// Every active device.
    async fn active(&self) -> DomainResult<Vec<Device>> {
        let mut devices = Vec::new();
        let mut offset = 0;
        loop {
            let query = DeviceQuery {
                owner: None,
                archived: false,
                page: PaginationOptions {
                    limit: PAGE,
                    offset,
                },
            };
            let page = self.devices.list(query).await?.items;
            let last = page.len() < PAGE as usize;
            devices.extend(
                page.into_iter()
                    .filter(|device| device.state == DeviceState::Active),
            );
            if last {
                return Ok(devices);
            }
            offset += PAGE;
        }
    }

    pub fn channels(&self) -> Vec<&'static str> {
        self.channels
            .iter()
            .map(|channel| channel.channel())
            .collect()
    }

    /// Tells `channel` in one message what it has not heard yet. `None` while it waits after a
    /// failure, otherwise how many alerts it was told of.
    pub async fn tell(&self, channel: &str) -> DomainResult<Option<usize>> {
        let Some(notifier) = self
            .channels
            .iter()
            .find(|notifier| notifier.channel() == channel)
        else {
            return Ok(None);
        };
        let channel = notifier.channel();
        let now = self.clock.now();
        let failures = match self.state().retries.get(channel) {
            Some((_, at)) if now < *at => return Ok(None),
            Some((failures, _)) => *failures,
            None => 0,
        };
        let news = self.news(channel, now).await?;
        if news.is_empty() {
            return Ok(Some(0));
        }
        if let Err(error) = notifier.send(&digest(&news)).await {
            let minutes = 2_i64.saturating_pow(failures).min(MAX_RETRY);
            let at = now + SignedDuration::from_mins(minutes);
            self.state()
                .retries
                .insert(channel, (failures.saturating_add(1), at));
            return Err(error);
        }
        self.state().retries.remove(channel);
        let notices: Vec<(Uuid, Notice)> = news
            .iter()
            .map(|(news, alert, _)| {
                let notice = Notice {
                    sent_at: now,
                    resolved: *news == News::Over,
                };
                (alert.id, notice)
            })
            .collect();
        self.repository.told(channel, &notices).await?;
        Ok(Some(news.len()))
    }

    async fn news(
        &self,
        channel: &str,
        now: Timestamp,
    ) -> DomainResult<Vec<(News, Alert, String)>> {
        let silences = self.repository.silences(now).await?;
        let mut names = HashMap::new();
        let mut items = Vec::new();
        for (alert, notice) in self.repository.untold(channel, now - LATE).await? {
            if silences.iter().any(|silence| silence.covers(&alert, now)) {
                continue;
            }
            let news = match (alert.resolved_at, notice) {
                (Some(_), Some(notice)) if !notice.resolved => News::Over,
                (Some(_), _) => continue,
                (None, _) if alert.acknowledged_at.is_some() => continue,
                (None, None) => News::New,
                (None, Some(notice)) if now.duration_since(notice.sent_at) >= REMINDER => {
                    News::Reminder
                }
                (None, Some(_)) => continue,
            };
            let name = self.name(alert.device, &mut names).await?;
            items.push((news, alert, name));
        }
        Ok(items)
    }

    /// The device's name, kept in `names`.
    async fn name(&self, id: Uuid, names: &mut HashMap<Uuid, String>) -> DomainResult<String> {
        if let Some(name) = names.get(&id) {
            return Ok(name.clone());
        }
        let device = self.devices.get(id).await?;
        let name = device.map_or_else(|| "Deleted device".to_owned(), |device| device.name);
        names.insert(id, name.clone());
        Ok(name)
    }

    /// Sends a test message to every channel, and says which failed and why.
    pub async fn test(
        &self,
        caller: &Caller,
    ) -> DomainResult<Vec<(&'static str, DomainResult<()>)>> {
        administrator(caller)?;
        let message = Message {
            title: "Headquarter test message".to_owned(),
            text: "Alerts from Headquarter arrive here.".to_owned(),
            urgent: false,
        };
        let mut results = Vec::new();
        for notifier in &self.channels {
            results.push((notifier.channel(), notifier.send(&message).await));
        }
        Ok(results)
    }

    /// Administrators see the alerts of every device, everybody else those of their own.
    pub async fn list(
        &self,
        caller: &Caller,
        query: AlertQuery,
    ) -> DomainResult<PaginatedResult<AlertView>> {
        let owner = if caller.reaches(Level::Administrator) {
            None
        } else {
            Some(
                caller
                    .id()
                    .ok_or_else(|| DomainError::forbidden("Sign in to see alerts."))?,
            )
        };
        let now = self.clock.now();
        let silences = self.repository.silences(now).await?;
        let page = self
            .repository
            .alerts(AlertQuery { owner, ..query })
            .await?;
        let mut names = HashMap::new();
        let mut items = Vec::new();
        for alert in page.items {
            items.push(AlertView {
                device_name: self.name(alert.device, &mut names).await?,
                silenced: alert.resolved_at.is_none()
                    && silences.iter().any(|silence| silence.covers(&alert, now)),
                alert,
            });
        }
        Ok(PaginatedResult {
            items,
            total: page.total,
        })
    }

    /// Stops the reminders of an open alert: somebody looks after it. For administrators and the
    /// device's owner; an alert the caller may not see does not exist for them.
    pub async fn acknowledge(&self, caller: &Caller, id: Uuid) -> DomainResult<AlertView> {
        let missing = || DomainError::not_found("Alert", id.to_string());
        let alert = self.repository.alert(id).await?.ok_or_else(missing)?;
        let device = self.devices.get(alert.device).await?.ok_or_else(missing)?;
        let by = caller
            .id()
            .filter(|_| device.details_visible_to(caller))
            .ok_or_else(missing)?;
        if !self
            .repository
            .acknowledge(id, self.clock.now(), by)
            .await?
        {
            return Err(DomainError::business_rule(
                "This alert is already over.",
                "ALERT_OVER",
            ));
        }
        let alert = self.repository.alert(id).await?.ok_or_else(missing)?;
        let now = self.clock.now();
        let silences = self.repository.silences(now).await?;
        Ok(AlertView {
            silenced: silences.iter().any(|silence| silence.covers(&alert, now)),
            device_name: device.name,
            alert,
        })
    }

    pub fn rules(&self, caller: &Caller) -> DomainResult<RulesView> {
        administrator(caller)?;
        let state = self.state();
        Ok(RulesView {
            file: state.file.clone(),
            rules: state.rules.clone(),
            channels: self.channels(),
        })
    }

    pub async fn silences(&self, caller: &Caller) -> DomainResult<Vec<Silence>> {
        administrator(caller)?;
        self.repository.silences(self.clock.now()).await
    }

    /// Holds back the messages about a device, a rule, both or everything for some time. Alerts
    /// are still raised and listed, and those open when the silence ends are told then.
    pub async fn silence(&self, caller: &Caller, new: NewSilence) -> DomainResult<Silence> {
        let by = administrator(caller)?;
        if !(1..=MAX_SILENCE).contains(&new.minutes) {
            return Err(DomainError::validation(format!(
                "A silence lasts 1 to {MAX_SILENCE} minutes."
            ))
            .with_field("minutes"));
        }
        if let Some(rule) = &new.rule
            && !self.state().rules.iter().any(|entry| entry.key == *rule)
        {
            return Err(
                DomainError::validation(format!("There is no rule {rule}.")).with_field("rule")
            );
        }
        let now = self.clock.now();
        let silence = Silence {
            id: Uuid::now_v7(),
            device: new.device,
            rule: new.rule,
            created_by: Some(by),
            created_at: now,
            ends_at: now + SignedDuration::from_mins(i64::from(new.minutes)),
        };
        let audit = Audit::new(
            now,
            Some(by),
            silence.device,
            AuditAction::AlertsSilenced,
            json!({ "rule": silence.rule, "minutes": new.minutes }),
        );
        self.repository.insert_silence(&silence, &audit).await?;
        Ok(silence)
    }

    pub async fn end_silence(&self, caller: &Caller, id: Uuid) -> DomainResult<()> {
        let by = administrator(caller)?;
        let now = self.clock.now();
        let missing = || DomainError::not_found("Silence", id.to_string());
        let silences = self.repository.silences(now).await?;
        let silence = silences
            .iter()
            .find(|silence| silence.id == id)
            .ok_or_else(missing)?;
        let audit = Audit::new(
            now,
            Some(by),
            silence.device,
            AuditAction::SilenceEnded,
            json!({ "rule": silence.rule }),
        );
        if self.repository.delete_silence(id, &audit).await? {
            Ok(())
        } else {
            Err(missing())
        }
    }
}

/// Laptops and phones report a battery; a device that has none says so.
fn runs_on_battery(device: &Device) -> bool {
    device.device_policy.fields.contains(&FieldId::Battery)
}

fn administrator(caller: &Caller) -> DomainResult<Uuid> {
    caller
        .id()
        .filter(|_| caller.reaches(Level::Administrator))
        .ok_or_else(|| DomainError::forbidden("Only administrators manage alerts."))
}

#[cfg(test)]
mod tests {
    use headquarter_protocol::{Platform, Value};

    use super::*;
    use crate::testing::{FixedClock, MemoryAlerts, MemoryDevices, MemoryNotifier, device};

    struct Setup {
        clock: Arc<FixedClock>,
        devices: Arc<MemoryDevices>,
        alerts: Arc<MemoryAlerts>,
        phone: Arc<MemoryNotifier>,
        service: AlertService,
        admin: Caller,
        owner: Caller,
        nas: Device,
    }

    fn account(level: Level) -> Caller {
        Caller::Account {
            id: Uuid::now_v7(),
            level,
        }
    }

    /// A hub with one server that shares every field and reports each minute.
    async fn setup() -> Setup {
        let clock = Arc::new(FixedClock::new());
        let owner = account(Level::User);
        let mut nas = device(Platform::Linux);
        nas.name = "nas".to_owned();
        nas.owner = owner.id();
        nas.interval = 60;
        nas.last_seen_at = clock.now();
        nas.owner_policy.fields = FieldId::ALL.iter().copied().collect();
        nas.device_policy.fields = nas.owner_policy.fields.clone();
        nas.device_policy.fields.remove(&FieldId::Battery);
        nas.device_policy.unavailable = [FieldId::Battery].into();
        let devices = Arc::new(MemoryDevices::default());
        devices.put(nas.clone());
        let alerts = Arc::new(MemoryAlerts::default());
        alerts.own(nas.id, owner.id().expect("account"));
        let phone = Arc::new(MemoryNotifier::default());
        let service = AlertService::new(
            alerts.clone(),
            devices.clone(),
            devices.clone(),
            clock.clone(),
            vec![phone.clone()],
            45,
            None,
        );
        Setup {
            clock,
            devices,
            alerts,
            phone,
            service,
            admin: account(Level::Administrator),
            owner,
            nas,
        }
    }

    impl Setup {
        /// A minute passes, the server reports `values`, and the job runs.
        async fn minute(&self, values: &[(FieldId, Value)]) {
            self.clock.advance(SignedDuration::from_mins(1));
            let now = self.clock.now();
            let mut nas = self.devices.device(self.nas.id);
            nas.last_seen_at = now;
            self.devices.put(nas.clone());
            let readings: Vec<Reading> = values
                .iter()
                .map(|(field, value)| Reading {
                    field: *field,
                    value: value.clone(),
                    sampled_at: now,
                    received_at: now,
                })
                .collect();
            self.devices
                .store(&nas, &readings, &[])
                .await
                .expect("stored");
            self.run().await;
        }

        async fn minutes(&self, count: u32, field: FieldId, value: f64) {
            for _ in 0..count {
                self.minute(&[(field, Value::Number(value))]).await;
            }
        }

        async fn silent(&self, minutes: i64) {
            self.clock.advance(SignedDuration::from_mins(minutes));
            self.run().await;
        }

        async fn run(&self) {
            self.service.evaluate().await.expect("evaluated");
            self.service.tell("test").await.expect("told");
        }

        async fn open(&self) -> Vec<String> {
            let mut open: Vec<String> = self
                .alerts
                .open()
                .await
                .expect("open")
                .into_iter()
                .map(|alert| alert.rule)
                .collect();
            open.sort();
            open
        }

        fn titles(&self) -> Vec<String> {
            self.phone
                .take()
                .into_iter()
                .map(|sent| sent.title)
                .collect()
        }
    }

    fn row(entries: &[(&str, &str)]) -> BTreeMap<String, String> {
        entries
            .iter()
            .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
            .collect()
    }

    #[tokio::test]
    async fn memory_raises_tells_once_and_recovers() {
        let setup = setup().await;
        setup.minutes(10, FieldId::Memory, 75.0).await;
        assert!(setup.open().await.is_empty());
        setup.minutes(3, FieldId::Memory, 75.0).await;
        assert_eq!(setup.open().await, ["memory-high"]);
        assert_eq!(
            setup.titles(),
            ["Warning: nas: Memory use is 75%, above 70%"],
            "told once"
        );
        setup.minutes(4, FieldId::Memory, 90.0).await;
        assert_eq!(setup.open().await, ["memory-critical", "memory-high"]);
        assert!(setup.phone.take()[0].urgent);
        setup.minutes(5, FieldId::Memory, 20.0).await;
        assert_eq!(setup.open().await.len(), 2, "not calm for long enough");
        setup.minutes(1, FieldId::Memory, 20.0).await;
        assert!(setup.open().await.is_empty());
        assert_eq!(setup.titles(), ["Alerts: 2 ended"]);
    }

    #[tokio::test]
    async fn a_device_that_stops_reporting_raises_an_alert() {
        let setup = setup().await;
        setup.minutes(1, FieldId::Memory, 90.0).await;
        setup.silent(4).await;
        assert!(setup.open().await.is_empty());
        setup.silent(1).await;
        assert_eq!(setup.open().await, ["device-offline"]);
        assert!(setup.titles()[0].starts_with("Critical: nas: Stopped reporting"));
        setup.minutes(6, FieldId::Memory, 20.0).await;
        assert!(setup.open().await.is_empty());
        assert!(setup.titles()[0].starts_with("Recovered: nas"));

        // One with a battery may be away for a day.
        let mut laptop = setup.devices.device(setup.nas.id);
        laptop.device_policy.unavailable.clear();
        laptop.device_policy.fields.insert(FieldId::Battery);
        setup.devices.put(laptop);
        setup.silent(23 * 60).await;
        assert!(setup.open().await.is_empty());
        setup.silent(60).await;
        assert_eq!(setup.open().await, ["portable-offline"]);
    }

    #[tokio::test]
    async fn an_old_reading_neither_raises_nor_ends_an_alert() {
        let setup = setup().await;
        setup.minute(&[(FieldId::Swap, Value::Number(80.0))]).await;
        assert_eq!(setup.open().await, ["swap-high"]);
        // The device answers but reports nothing new.
        for _ in 0..20 {
            setup.minute(&[]).await;
        }
        assert_eq!(setup.open().await, ["swap-high"]);
    }

    #[tokio::test]
    async fn disks_services_and_containers_raise_alerts() {
        let setup = setup().await;
        let disk = row(&[("disk", "/dev/sda"), ("health", "Failed")]);
        let service = row(&[("name", "backup"), ("state", "failed"), ("restarts", "0")]);
        let container = row(&[("name", "web"), ("state", "exited"), ("restarts", "0")]);
        let bad = [
            (FieldId::Smart, Value::Records(vec![disk])),
            (FieldId::Services, Value::Records(vec![service])),
            (FieldId::Containers, Value::Records(vec![container])),
        ];
        setup.minute(&bad).await;
        assert_eq!(setup.open().await, ["disk-health", "service-failed"]);
        assert_eq!(setup.titles(), ["Alerts: 2 new"]);
        for _ in 0..10 {
            setup.minute(&bad).await;
        }
        assert_eq!(
            setup.open().await,
            ["container-stopped", "disk-health", "service-failed"]
        );
        // The service is well once it is not listed; a disk that vanished is not.
        let none = [
            (FieldId::Smart, Value::Records(vec![])),
            (FieldId::Services, Value::Records(vec![])),
            (FieldId::Containers, Value::Records(vec![])),
        ];
        for _ in 0..6 {
            setup.minute(&none).await;
        }
        let ended: BTreeMap<String, Option<Resolution>> = setup
            .alerts
            .all()
            .into_iter()
            .map(|alert| (alert.rule, alert.resolution))
            .collect();
        assert_eq!(ended["service-failed"], Some(Resolution::Recovered));
        assert_eq!(ended["disk-health"], Some(Resolution::Unwatched));
        assert_eq!(ended["container-stopped"], Some(Resolution::Unwatched));
    }

    #[tokio::test]
    async fn a_service_that_keeps_restarting_raises_an_alert() {
        let setup = setup().await;
        let web = |count: &str| {
            let row = row(&[("name", "web"), ("state", "active"), ("restarts", count)]);
            [(FieldId::Services, Value::Records(vec![row]))]
        };
        // Known restarts from before the hub looked.
        setup.minute(&web("9")).await;
        assert!(setup.open().await.is_empty());
        setup
            .minute(&[(FieldId::Services, Value::Records(vec![]))])
            .await;
        setup.minute(&web("2")).await;
        assert!(setup.open().await.is_empty());
        setup.minute(&web("5")).await;
        assert_eq!(setup.open().await, ["service-restarts"]);
    }

    #[tokio::test]
    async fn a_missing_user_snapshot_does_not_recover_a_failed_service() {
        let setup = setup().await;
        let field = FieldId::Services;
        let failed = row(&[("name", "web"), ("state", "failed"), ("restarts", "0")]);
        let mut user_failed = failed.clone();
        user_failed.insert("manager".to_owned(), "user:1001".to_owned());
        let coverage = |state: &str| row(&[("manager", "user:1001"), ("state", state)]);
        setup
            .minute(&[(
                field,
                Value::Records(vec![failed, user_failed, coverage("observed")]),
            )])
            .await;
        assert_eq!(setup.open().await, ["service-failed", "service-failed"]);

        for _ in 0..6 {
            setup
                .minute(&[(field, Value::Records(vec![coverage("unavailable")]))])
                .await;
        }
        let alerts = setup.alerts.all();
        let user = alerts
            .iter()
            .find(|alert| alert.instance == "user:1001/web")
            .unwrap();
        let system = alerts.iter().find(|alert| alert.instance == "web").unwrap();
        assert_eq!(system.resolution, Some(Resolution::Recovered));
        assert_eq!(user.resolution, None);

        for _ in 0..6 {
            setup
                .minute(&[(field, Value::Records(vec![coverage("observed")]))])
                .await;
        }
        assert!(setup.open().await.is_empty());
        assert!(
            setup
                .alerts
                .all()
                .iter()
                .all(|alert| alert.resolution == Some(Resolution::Recovered))
        );
    }

    #[tokio::test]
    async fn user_service_restart_rule_uses_the_users_own_baseline() {
        let setup = setup().await;
        let field = FieldId::Services;
        let readings = |state: &str, count: Option<&str>| {
            let mut rows = vec![row(&[("manager", "user:1001"), ("state", state)])];
            if let Some(count) = count {
                rows.push(row(&[
                    ("name", "web"),
                    ("manager", "user:1001"),
                    ("state", "active"),
                    ("restarts", count),
                ]));
            }
            [(field, Value::Records(rows))]
        };
        setup.minute(&readings("observed", None)).await;
        setup.minute(&readings("unavailable", None)).await;
        setup.minute(&readings("observed", Some("9"))).await;
        assert!(
            setup.open().await.is_empty(),
            "the coverage gap gives no baseline"
        );
        setup.minute(&readings("observed", Some("14"))).await;
        assert_eq!(setup.open().await, ["service-restarts"]);
        assert_eq!(setup.alerts.all()[0].instance, "user:1001/web");
    }

    #[tokio::test]
    async fn an_alert_nobody_watches_any_more_does_not_recover() {
        let setup = setup().await;
        setup.minute(&[(FieldId::Swap, Value::Number(80.0))]).await;
        setup.titles();
        assert_eq!(
            setup
                .service
                .load(Ok("rules:\n  swap-high:\n    enabled: false\n")),
            None
        );
        setup.minute(&[(FieldId::Swap, Value::Number(80.0))]).await;
        assert!(setup.open().await.is_empty());
        assert!(setup.titles()[0].starts_with("No longer watched: nas"));
        // A broken file keeps the last good rules.
        assert!(setup.service.load(Ok("rules: [")).is_some());
        let view = setup.service.rules(&setup.admin).expect("rules");
        assert!(view.file.error.is_some());
        assert!(
            view.rules
                .iter()
                .any(|rule| rule.key == "swap-high" && !rule.enabled)
        );
    }

    #[tokio::test]
    async fn acknowledging_ends_the_reminders() {
        let setup = setup().await;
        setup.minute(&[(FieldId::Swap, Value::Number(80.0))]).await;
        setup.titles();
        let day = 24 * 60;
        let again = || setup.minute(&[(FieldId::Swap, Value::Number(80.0))]);
        setup.clock.advance(SignedDuration::from_mins(day));
        again().await;
        assert!(setup.titles()[0].starts_with("Still open: nas"));

        let id = setup.alerts.open().await.expect("open")[0].id;
        for stranger in [account(Level::User), account(Level::Manager), Caller::Guest] {
            assert!(matches!(
                setup.service.acknowledge(&stranger, id).await,
                Err(DomainError::EntityNotFound { .. })
            ));
        }
        let alert = setup
            .service
            .acknowledge(&setup.owner, id)
            .await
            .expect("acknowledged");
        assert_eq!(alert.alert.acknowledged_by, setup.owner.id());
        setup.clock.advance(SignedDuration::from_mins(day));
        again().await;
        assert!(setup.titles().is_empty());
        assert_eq!(setup.open().await, ["swap-high"]);
    }

    #[tokio::test]
    async fn a_silence_holds_messages_back_until_it_ends() {
        let setup = setup().await;
        let new = NewSilence {
            device: Some(setup.nas.id),
            rule: Some("swap-high".to_owned()),
            minutes: 3,
        };
        for caller in [&setup.owner, &account(Level::Manager)] {
            assert!(setup.service.silence(caller, new.clone()).await.is_err());
        }
        for bad in [
            NewSilence {
                minutes: 0,
                ..new.clone()
            },
            NewSilence {
                rule: Some("none".to_owned()),
                ..new.clone()
            },
        ] {
            assert!(setup.service.silence(&setup.admin, bad).await.is_err());
        }
        setup
            .service
            .silence(&setup.admin, new)
            .await
            .expect("silenced");
        let swap = [(FieldId::Swap, Value::Number(80.0))];
        setup.minute(&swap).await;
        assert_eq!(setup.open().await, ["swap-high"]);
        assert!(setup.titles().is_empty());
        let list = setup
            .service
            .list(&setup.owner, AlertQuery::default())
            .await
            .expect("listed");
        assert!(list.items[0].silenced);
        setup.minute(&swap).await;
        setup.minute(&swap).await;
        assert_eq!(setup.titles().len(), 1, "told when the silence ended");
    }

    #[tokio::test]
    async fn a_channel_that_fails_is_tried_again_later() {
        let setup = setup().await;
        setup.phone.fail(true);
        setup.clock.advance(SignedDuration::from_mins(1));
        let swap = [(FieldId::Swap, Value::Number(80.0))];
        let now = setup.clock.now();
        let reading = Reading {
            field: FieldId::Swap,
            value: swap[0].1.clone(),
            sampled_at: now,
            received_at: now,
        };
        setup
            .devices
            .store(&setup.nas, &[reading], &[])
            .await
            .expect("stored");
        setup.service.evaluate().await.expect("evaluated");
        assert!(setup.service.tell("test").await.is_err());
        assert_eq!(setup.service.tell("test").await.expect("waits"), None);
        setup.phone.fail(false);
        setup.minute(&swap).await;
        assert_eq!(setup.titles().len(), 1);
    }

    #[tokio::test]
    async fn people_see_the_alerts_of_their_own_devices() {
        let setup = setup().await;
        setup.minute(&[(FieldId::Swap, Value::Number(80.0))]).await;
        let list = async |caller: &Caller| {
            setup
                .service
                .list(caller, AlertQuery::default())
                .await
                .map(|page| page.items.len())
        };
        assert_eq!(list(&setup.admin).await.expect("listed"), 1);
        assert_eq!(list(&setup.owner).await.expect("listed"), 1);
        assert_eq!(list(&account(Level::Manager)).await.expect("listed"), 0);
        assert!(list(&Caller::Guest).await.is_err());
        assert!(setup.service.rules(&setup.owner).is_err());
        assert!(setup.service.test(&setup.owner).await.is_err());
    }
}
