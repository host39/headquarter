//! The agent's loop ([ADR-008], "Transport"): one thread and one kept-alive connection. Each turn
//! fetches settings when the hub says they changed, announces the capabilities once per run,
//! collects a sample when one is due, reads new log lines when they are due, sends results,
//! buffered samples and log lines, and then long polls. The poll's wait ends when the next report
//! or log read is due, so the process sleeps in a socket read between them and has no timer of
//! its own.
//!
//! The consent filter ([ADR-010], "Enforcement") lives here: the agent collects only fields in
//! the intersection of its device policy and the owner policy it last received (nothing before it
//! has one), and refuses commands outside it, checked again when each command runs.
//!
//! [ADR-008]: https://github.com/host39/headquarter/blob/main/docs/adr/008-agent-transport-and-wire-protocol.md
//! [ADR-010]: https://github.com/host39/headquarter/blob/main/docs/adr/010-consent-and-permission-model.md

use std::collections::{BTreeSet, VecDeque};
use std::io;
#[cfg(feature = "update")]
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use headquarter_protocol::limits::{
    BODY_BYTES, LOG_LINES, MAX_RESULTS, POLL_BYTES, POLL_COMMANDS, TEXT_BYTES,
};
use headquarter_protocol::{
    Action, Background, Capabilities, Command, CommandResult, DevicePolicy, FieldId, Keys, Line,
    Logs, Outcome, Platform, Poll, Refusal, Report, Results, Rotate, Sample, Settings, State,
    paths,
};
#[cfg(feature = "update")]
use headquarter_protocol::{Download, limits::ARTIFACT_BYTES};
use serde::de::DeserializeOwned;
use uuid::Uuid;

use crate::buffer::Buffer;
use crate::config::Config;
use crate::error::Failure;
use crate::http::{Connection, Route, encode};
use crate::identity::Identity;
use crate::modules::Modules;
#[cfg(all(target_os = "linux", feature = "palladium"))]
use crate::modules::palladium::live_activity::ActivityViews;
use crate::store::{BUFFER, KEY, NEXT_KEY, Saved, Store};
use crate::system::{end_of, now, platform, random};
use crate::tls;
#[cfg(feature = "update")]
use crate::update;
use crate::{VERSION, backoff::Backoff};

/// Time the hub gets to answer a request other than a poll.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
/// Time a poll answer may take beyond its wait.
const POLL_SLACK: Duration = Duration::from_secs(30);
/// Room for the integer poll wait to round up and the hub to answer before Activity cleanup.
#[cfg(all(target_os = "linux", feature = "palladium"))]
const ACTIVITY_POLL_SLACK: Duration = Duration::from_secs(2);
/// Raw JSON of one report batch; well inside the hub's body limits even before gzip.
const BATCH_BYTES: usize = BODY_BYTES - 4 * 1024;
/// Command ids remembered since start, so a repeated id is ignored.
const SEEN: usize = 1024;
/// Time one release file may take to download.
#[cfg(feature = "update")]
const DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(5 * 60);
/// How often new log lines are read while a log source is shared.
const LOG_EVERY: Duration = Duration::from_secs(60);
/// A refusal by the hub is logged at most this often.
const QUIET: Duration = Duration::from_secs(60 * 60);
/// Most turns of one phone run: the first learns the state, the next reports; settings, results
/// and a rotation take a few more.
const CYCLE_TURNS: usize = 8;

/// Delays of the loop. Tests shorten them.
#[derive(Clone, Copy, Debug)]
pub struct Timing {
    /// The first backoff after a failure; it doubles with each further failure.
    pub backoff: Duration,
    /// Longest backoff after a network or server failure.
    pub network: Duration,
    /// Longest backoff after the hub refused the device or its protocol version.
    pub refused: Duration,
    /// Longest spread of the first report after start, so routers that boot together do not
    /// report together. It never exceeds a tenth of the interval.
    pub spread: Duration,
}

impl Default for Timing {
    fn default() -> Self {
        Self {
            backoff: Duration::from_secs(5),
            network: Duration::from_secs(5 * 60),
            refused: Duration::from_secs(60 * 60),
            spread: Duration::from_secs(60 * 60),
        }
    }
}

/// The open connection and whether it uses the next key of a rotation.
struct Open {
    http: Connection,
    next: bool,
    #[cfg(all(target_os = "linux", feature = "palladium"))]
    activity: ActivityViews,
}

/// What one [`Agent::cycle`] learned.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cycle {
    /// When the next run is due.
    pub interval: Duration,
    /// The device's state on the hub; `None` when the hub did not say.
    pub state: Option<State>,
}

pub struct Agent {
    config: Config,
    platform: Platform,
    store: Store,
    modules: Modules,
    policy: DevicePolicy,
    saved: Saved,
    key: Identity,
    /// The next key while a rotation runs.
    next: Option<Identity>,
    connection: Option<Open>,
    /// The device state from the last poll answer; unknown until the first.
    state: Option<State>,
    settings_due: bool,
    announced: bool,
    report_at: Option<Instant>,
    buffer: Buffer<Sample>,
    /// Log lines waiting for the hub (#52).
    logs: Buffer<Line>,
    /// Lines dropped since the last batch reached the hub, because the log buffer was full.
    dropped: u64,
    /// When log lines are read next; `None` while no log source is shared.
    logs_at: Option<Instant>,
    results: Vec<CommandResult>,
    seen: VecDeque<Uuid>,
    backoff: Backoff,
    timing: Timing,
    quiet_until: Option<Instant>,
    /// How Android limits the app's background work, sent with the capabilities.
    background: Option<Background>,
    /// The release keys updates are checked with.
    #[cfg_attr(
        not(feature = "update"),
        expect(dead_code, reason = "used by updates only")
    )]
    keys: Keys,
    /// This run told the updater it polled the hub.
    #[cfg(feature = "update")]
    healthy: bool,
    /// The update command whose outcome waits to reach the hub.
    #[cfg(feature = "update")]
    reporting: Option<Uuid>,
}

impl Agent {
    /// Loads the enrollment for a client with its own modules, such as Android.
    /// Use [`Self::start_with`] to construct built-ins from the effective configuration.
    /// `keys` are the release keys updates are checked with ([`Keys::builtin`] outside tests).
    pub fn start(
        config: Config,
        modules: Modules,
        timing: Timing,
        keys: Keys,
    ) -> Result<Self, Failure> {
        Self::start_with(config, |_| modules, timing, keys)
    }

    /// Build modules only after the enrollment's Read Only setting has narrowed the config.
    pub fn start_with(
        mut config: Config,
        build: impl FnOnce(&Config) -> Modules,
        timing: Timing,
        keys: Keys,
    ) -> Result<Self, Failure> {
        let platform = platform();
        let store = config.store().map_err(Failure::State)?;
        let saved = store
            .load()
            .map_err(Failure::State)?
            .ok_or(Failure::NotEnrolled)?;
        let key = Identity::load(
            store
                .read(KEY)
                .map_err(Failure::State)?
                .ok_or(Failure::NotEnrolled)?,
        )?;
        // A next key that does not load is useless: the hub learns of a new one on request.
        let next = store
            .read(NEXT_KEY)
            .map_err(Failure::State)?
            .and_then(|pkcs8| Identity::load(pkcs8).ok());
        config.read_only |= saved.read_only;
        let mut modules = build(&config);
        if config.read_only {
            // Embedders may supply their own modules instead of using the built-ins.
            modules.actuators.clear();
        }
        let policy = modules.policy(&config, platform);
        policy.validate(platform)?;
        Ok(Self {
            buffer: Buffer::new(config.buffer(platform)),
            logs: Buffer::new(config.log_buffer(platform)),
            dropped: 0,
            logs_at: None,
            config,
            platform,
            store,
            modules,
            policy,
            saved,
            key,
            next,
            connection: None,
            state: None,
            settings_due: false,
            announced: false,
            report_at: None,
            results: Vec::new(),
            seen: VecDeque::new(),
            backoff: Backoff::new(timing.backoff),
            timing,
            quiet_until: None,
            background: None,
            keys,
            #[cfg(feature = "update")]
            healthy: false,
            #[cfg(feature = "update")]
            reporting: None,
        })
    }

    /// The device id.
    pub fn device(&self) -> Uuid {
        self.saved.device
    }

    /// Sets the background limits Android reports for the app (ADR-013).
    pub fn set_background(&mut self, background: Background) {
        self.background = Some(background);
    }

    /// One run of a phone's periodic job ([ADR-013]): the process ends between runs, so a sample
    /// is taken at once, the buffer comes from and goes back to the state directory, and the run
    /// ends once the hub has taken everything and has nothing more for it (with a poll wait of 0
    /// the poll answers at once), or the device is not active. Returns the report interval.
    ///
    /// [ADR-013]: https://github.com/host39/headquarter/blob/main/docs/adr/013-android-agent-without-ui.md
    pub fn cycle(mut self) -> Result<Cycle, Failure> {
        let waiting = match self.store.read(BUFFER) {
            Ok(waiting) => waiting,
            // Sealed with a key the phone has lost since: dropped like one that does not parse.
            Err(error) if error.kind() == io::ErrorKind::InvalidData => None,
            Err(error) => return Err(Failure::State(error)),
        };
        if let Some(bytes) = waiting {
            // A buffer that does not parse is dropped rather than blocking every later run.
            let samples: Vec<Sample> = serde_json::from_slice(&bytes).unwrap_or_default();
            for sample in samples {
                self.buffer.push(sample);
            }
        }
        // Collected before the hub is reached, within the last agreed policy, so a run without a
        // network still keeps its sample for the next.
        self.report_at = Some(Instant::now());
        self.collect();
        let mut outcome = Ok(());
        for _ in 0..CYCLE_TURNS {
            match self.turn() {
                Ok(pause) => {
                    let waiting =
                        !self.announced || !self.buffer.is_empty() || !self.results.is_empty();
                    if self.state != Some(State::Active) || !(pause.is_zero() || waiting) {
                        break;
                    }
                }
                Err(failure) => {
                    outcome = Err(failure);
                    break;
                }
            }
        }
        let samples: Vec<&Sample> = self.buffer.items().collect();
        let bytes = serde_json::to_vec(&samples).map_err(|error| Failure::State(error.into()))?;
        self.store.write(BUFFER, &bytes).map_err(Failure::State)?;
        outcome.map(|()| Cycle {
            interval: self.interval(),
            state: self.state,
        })
    }

    /// Runs until `stop` is set. Failures close the connection and back off; nothing ends the
    /// loop but `stop`.
    pub fn run(&mut self, stop: &AtomicBool) {
        tracing::info!(
            device = %self.saved.device,
            fingerprint = %self.key.key.fingerprint(),
            platform = %self.platform,
            "agent.started"
        );
        while !stop.load(Ordering::Relaxed) {
            let pause = match self.turn() {
                Ok(pause) => {
                    self.backoff.reset();
                    pause
                }
                Err(failure) => {
                    self.connection = None;
                    self.delay(&failure)
                }
            };
            if !pause.is_zero() {
                thread::sleep(pause);
            }
        }
        #[cfg(all(target_os = "linux", feature = "palladium"))]
        {
            self.connection = None;
        }
    }

    /// One turn of the loop; returns how long to sleep before the next.
    fn turn(&mut self) -> Result<Duration, Failure> {
        if self.connection.is_none() {
            self.connect()?;
        }
        if self.settings_due {
            self.fetch_settings()?;
        }
        if self.state == Some(State::Active) {
            if !self.announced {
                self.announce()?;
            }
            self.collect();
            self.read_logs();
            self.send_results()?;
            self.send_reports()?;
            self.send_logs()?;
        }
        self.poll()
    }

    fn connect(&mut self) -> Result<(), Failure> {
        // During a rotation the next key goes first; the hub refuses it until it knows it.
        let (identity, next) = match &self.next {
            Some(identity) => (identity, true),
            None => (&self.key, false),
        };
        let config = tls::client(identity, &self.saved.pins).map_err(io::Error::other)?;
        let http = Connection::open(route(&self.config), config)?;
        tracing::debug!(next, "agent.hub.connected");
        self.connection = Some(Open {
            http,
            next,
            #[cfg(all(target_os = "linux", feature = "palladium"))]
            activity: ActivityViews::default(),
        });
        Ok(())
    }

    /// Sends a message and returns the answer's body.
    fn request(
        &mut self,
        path: &str,
        body: (Vec<u8>, bool),
        timeout: Duration,
    ) -> Result<Vec<u8>, Failure> {
        self.exchange(path, body, timeout, POLL_BYTES)
    }

    /// [`Self::request`] with an answer of at most `limit` bytes.
    fn exchange(
        &mut self,
        path: &str,
        (body, gzip): (Vec<u8>, bool),
        timeout: Duration,
        limit: usize,
    ) -> Result<Vec<u8>, Failure> {
        let open = self.connection.as_mut().ok_or(Failure::Closed)?;
        let next = open.next;
        let response = open.http.post_limited(path, &body, gzip, timeout, limit)?;
        if response.close {
            self.connection = None;
        }
        if next && response.status == 401 {
            // The hub never recorded the next key: go back to the current one.
            tracing::info!("agent.key.next-refused");
            self.next = None;
            self.store.remove(NEXT_KEY).map_err(Failure::State)?;
            return Err(Failure::Closed);
        }
        let body = response.into_body()?;
        if next {
            self.promote()?;
        }
        Ok(body)
    }

    fn call<T: DeserializeOwned>(
        &mut self,
        path: &str,
        body: (Vec<u8>, bool),
        timeout: Duration,
    ) -> Result<T, Failure> {
        let body = self.request(path, body, timeout)?;
        serde_json::from_slice(&body).map_err(|error| Failure::Answer(error.to_string()))
    }

    /// The hub answered a request made with the next key, so that key is now the device key.
    fn promote(&mut self) -> Result<(), Failure> {
        if let Some(next) = self.next.take() {
            self.store.rename(NEXT_KEY, KEY).map_err(Failure::State)?;
            tracing::info!(fingerprint = %next.key.fingerprint(), "agent.key.rotated");
            self.key = next;
        }
        if let Some(open) = &mut self.connection {
            open.next = false;
        }
        Ok(())
    }

    fn fetch_settings(&mut self) -> Result<(), Failure> {
        let settings: Settings =
            self.call(paths::SETTINGS, (Vec::new(), false), REQUEST_TIMEOUT)?;
        settings
            .validate()
            .map_err(|error| Failure::Answer(error.to_string()))?;
        self.settings_due = false;
        if settings == self.saved.settings {
            return Ok(());
        }
        let saved = Saved {
            device: self.saved.device,
            read_only: self.saved.read_only,
            pins: settings.pins.clone(),
            settings,
        };
        // Kept so that after a reboot without the hub the agent collects what was last agreed.
        self.store.save(&saved).map_err(Failure::State)?;
        self.saved = saved;
        tracing::info!(
            version = self.saved.settings.version,
            "agent.settings.updated"
        );
        let latest = Instant::now() + self.interval();
        if self.report_at.is_some_and(|at| at > latest) {
            self.report_at = Some(latest);
        }
        Ok(())
    }

    fn announce(&mut self) -> Result<(), Failure> {
        let message = Capabilities {
            agent: VERSION.to_owned(),
            supported: self.modules.capabilities(&self.config, self.platform),
            policy: self.policy.clone(),
            background: self.background,
            sent: now(),
        };
        self.request(paths::CAPABILITIES, encode(&message), REQUEST_TIMEOUT)?;
        self.announced = true;
        Ok(())
    }

    /// The report interval: the owner's, unless the config sets a longer minimum.
    fn interval(&self) -> Duration {
        let seconds = self
            .saved
            .settings
            .interval
            .max(self.config.interval.unwrap_or(0));
        Duration::from_secs(u64::from(seconds))
    }

    /// Collects a sample when one is due, only of the fields both policies allow.
    fn collect(&mut self) {
        let now_at = Instant::now();
        let interval = self.interval();
        let Some(at) = self.report_at else {
            let spread = self.timing.spread.min(interval / 10);
            self.report_at = Some(now_at + jitter(spread));
            return;
        };
        if at > now_at {
            return;
        }
        self.report_at = Some(now_at + interval + jitter(interval / 10));
        let effective = self.policy.effective(&self.saved.settings.policy);
        if effective.fields.is_empty() {
            return;
        }
        let values = self.modules.collect(&effective.fields);
        if values.is_empty() {
            return;
        }
        let dropped = self.buffer.push(Sample {
            time: now(),
            values,
        });
        if dropped > 0 {
            tracing::warn!(dropped, "agent.buffer.full");
        }
    }

    /// Reads new log lines when due, only from the sources both policies share. The buffer keeps
    /// the newest lines: when it is full the oldest go and are counted for the hub (#52).
    fn read_logs(&mut self) {
        let effective = self.policy.effective(&self.saved.settings.policy);
        let shared = effective.paths.len()
            + effective
                .fields
                .iter()
                .filter(|field| field.is_log())
                .count();
        let now_at = Instant::now();
        if shared == 0 {
            // Tails forget their positions, so sharing again starts at the end.
            if self.logs_at.take().is_some() {
                self.modules.read(&effective);
            }
            return;
        }
        if self.logs_at.is_some_and(|at| at > now_at) {
            return;
        }
        self.logs_at = Some(now_at + LOG_EVERY);
        let mut dropped = 0;
        let lines = self.modules.read(&effective);
        self.dropped = self.dropped.saturating_add(self.modules.skipped());
        for line in lines {
            dropped += self.logs.push(line);
        }
        if dropped > 0 {
            tracing::warn!(dropped, "agent.logs.buffer-full");
            self.dropped = self
                .dropped
                .saturating_add(u64::try_from(dropped).unwrap_or(u64::MAX));
        }
    }

    fn send_logs(&mut self) -> Result<(), Failure> {
        while !self.logs.is_empty() {
            let lines = self.logs.batch(BATCH_BYTES, LOG_LINES);
            let count = lines.len();
            let message = Logs {
                lines,
                dropped: self.dropped,
                sent: now(),
            };
            match self.request(paths::LOGS, encode(&message), REQUEST_TIMEOUT) {
                Ok(_) => {
                    self.logs.remove(count);
                    self.dropped = 0;
                }
                // The hub will never take these lines (a source it refuses, too large).
                Err(failure) if matches!(failure.status(), Some(400 | 413)) => {
                    tracing::warn!(count, error = %failure, "agent.logs.rejected");
                    self.logs.remove(count);
                }
                Err(failure) => return Err(failure),
            }
        }
        Ok(())
    }

    fn send_reports(&mut self) -> Result<(), Failure> {
        while !self.buffer.is_empty() {
            let mut samples = self.buffer.batch(BATCH_BYTES, usize::MAX);
            let count = samples.len();
            // What was switched off while the samples waited does not leave the device.
            keep_shared(
                &mut samples,
                &self.policy.effective(&self.saved.settings.policy).fields,
            );
            if samples.is_empty() {
                self.buffer.remove(count);
                continue;
            }
            let report = Report {
                samples,
                sent: now(),
            };
            match self.request(paths::REPORTS, encode(&report), REQUEST_TIMEOUT) {
                Ok(_) => self.buffer.remove(count),
                // The hub will never take these samples (a field it refuses, too large).
                Err(failure) if matches!(failure.status(), Some(400 | 413)) => {
                    tracing::warn!(count, error = %failure, "agent.report.rejected");
                    self.buffer.remove(count);
                }
                Err(failure) => return Err(failure),
            }
        }
        Ok(())
    }

    fn send_results(&mut self) -> Result<(), Failure> {
        if self.results.is_empty() {
            return Ok(());
        }
        match self.send_these(self.results.clone()) {
            Ok(()) => self.results.clear(),
            // One the hub will never take must not take the others with it.
            Err(failure) if failure.status() == Some(400) => {
                while let Some(result) = self.results.first().cloned() {
                    match self.send_these(vec![result]) {
                        Ok(()) => {}
                        Err(failure) if failure.status() == Some(400) => {
                            tracing::warn!(error = %failure, "agent.results.rejected");
                        }
                        Err(failure) => return Err(failure),
                    }
                    self.results.remove(0);
                }
            }
            Err(failure) => return Err(failure),
        }
        #[cfg(feature = "update")]
        if let Some(command) = self.reporting.take()
            && let Err(error) = update::reported(&self.config.updates(), command)
        {
            tracing::warn!(error = %error, "agent.update.report-not-recorded");
        }
        Ok(())
    }

    fn send_these(&mut self, results: Vec<CommandResult>) -> Result<(), Failure> {
        let message = Results {
            results,
            sent: now(),
        };
        self.request(paths::RESULTS, encode(&message), REQUEST_TIMEOUT)
            .map(drop)
    }

    /// The long poll, held until the hub's wait or the next report, whichever comes first.
    fn poll(&mut self) -> Result<Duration, Failure> {
        let hub_wait = self.saved.settings.wait;
        let now_at = Instant::now();
        let until_report = [self.report_at, self.logs_at]
            .into_iter()
            .flatten()
            .min()
            .map(|at| at.saturating_duration_since(now_at));
        let poll_until = until_report;
        #[cfg(all(target_os = "linux", feature = "palladium"))]
        let until_view = self.connection.as_mut().and_then(|open| {
            open.activity.expire(now_at);
            open.activity
                .next_expiry()
                .map(|at| at.saturating_duration_since(now_at))
        });
        #[cfg(all(target_os = "linux", feature = "palladium"))]
        let poll_until = poll_until.into_iter().chain(until_view).min();
        let own = poll_until
            .map(|until| u32::try_from(until.as_secs() + 1).unwrap_or(u32::MAX))
            .filter(|own| *own < hub_wait);
        let message = Poll {
            settings: self.saved.settings.version,
            wait: own,
            sent: now(),
        };
        let timeout = Duration::from_secs(u64::from(own.unwrap_or(hub_wait))) + POLL_SLACK;
        #[cfg(all(target_os = "linux", feature = "palladium"))]
        let timeout = until_view.map_or(timeout, |until| timeout.min(until + ACTIVITY_POLL_SLACK));
        #[cfg(all(target_os = "linux", feature = "palladium"))]
        let (answer, status_offer, policy_offer, activity_offer, preview_offer) = {
            use headquarter_protocol::{LivePoll, LivePollAnswer};

            let eligible = hub_wait > 0
                && self.platform == Platform::Linux
                && self.state == Some(State::Active)
                && self.next.is_none();
            let firewall_status = eligible && self.config.palladium_socket.is_some();
            let firewall_policy = eligible && self.config.palladium_policy_socket.is_some();
            let firewall_policy_preview =
                eligible && self.config.palladium_policy_preview_socket.is_some();
            let firewall_activity = eligible && self.config.palladium_activity_socket.is_some();
            let message = LivePoll {
                poll: message,
                firewall_status,
                firewall_status_conditional: firewall_status,
                firewall_policy,
                firewall_policy_preview,
                firewall_policy_conditional: firewall_policy,
                firewall_policy_destinations: firewall_policy,
                firewall_activity,
                firewall_activity_repeat: firewall_activity,
            };
            let reply: LivePollAnswer =
                self.call(paths::POLL, encode(&message), timeout)
                    .map_err(|error| {
                        if matches!(error, Failure::Answer(_)) {
                            Failure::Answer("invalid poll reply".to_owned())
                        } else {
                            error
                        }
                    })?;
            let one_offer = [
                reply.firewall_status.is_some(),
                reply.firewall_policy.is_some(),
                reply.firewall_activity.is_some(),
                reply.firewall_policy_preview.is_some(),
            ]
            .into_iter()
            .filter(|present| *present)
            .count()
                == 1
                && (reply.firewall_status_conditional.is_none()
                    || (firewall_status && reply.firewall_status.is_some()))
                && (reply.firewall_policy_conditional.is_none()
                    || (firewall_policy && reply.firewall_policy.is_some()));
            (
                reply.answer,
                reply
                    .firewall_status
                    .filter(|_| firewall_status && one_offer)
                    .map(|read| (read, reply.firewall_status_conditional)),
                reply
                    .firewall_policy
                    .filter(|_| firewall_policy && one_offer)
                    .map(|read| (read, reply.firewall_policy_conditional)),
                reply
                    .firewall_activity
                    .filter(|_| firewall_activity && one_offer),
                reply
                    .firewall_policy_preview
                    .filter(|_| firewall_policy_preview && one_offer),
            )
        };
        #[cfg(not(all(target_os = "linux", feature = "palladium")))]
        let answer: headquarter_protocol::PollAnswer =
            self.call(paths::POLL, encode(&message), timeout)?;
        if self.state != Some(answer.state) {
            tracing::info!(state = ?answer.state, "agent.state.changed");
        }
        self.state = Some(answer.state);
        self.settings_due = answer.settings != self.saved.settings.version;
        #[cfg(all(target_os = "linux", feature = "palladium"))]
        if let Some(open) = &mut self.connection {
            if answer.state != State::Active || self.settings_due || answer.rotate {
                open.activity.clear();
            } else {
                open.activity.expire(Instant::now());
            }
        }
        #[cfg(all(target_os = "linux", feature = "palladium"))]
        if answer.state == State::Active
            && !self.settings_due
            && !answer.rotate
            && answer.commands.is_empty()
        {
            if let Some((offer, condition)) = status_offer {
                self.send_firewall_status(offer, condition.as_ref());
            }
            if let Some((offer, condition)) = policy_offer {
                self.send_firewall_policy(offer, condition.as_ref());
            }
            if let Some(offer) = activity_offer {
                self.send_firewall_activity(offer);
            }
            if let Some(offer) = preview_offer {
                self.send_firewall_policy_preview(offer);
            }
        }
        #[cfg(feature = "update")]
        if answer.state == State::Active {
            self.check_update();
        }
        for command in answer.commands.iter().take(POLL_COMMANDS) {
            if let Some(result) = self.command(command) {
                self.keep(result);
            }
        }
        if answer.rotate {
            self.rotate()?;
        }
        // A wait of 0 is plain periodic polling: sleep until the next report unless work waits.
        if hub_wait == 0 && !self.settings_due && self.results.is_empty() && !answer.rotate {
            return Ok(until_report.unwrap_or_else(|| self.interval()));
        }
        Ok(Duration::ZERO)
    }

    #[cfg(all(target_os = "linux", feature = "palladium"))]
    fn send_firewall_status(
        &mut self,
        offer: headquarter_protocol::FirewallRead,
        condition: Option<&headquarter_protocol::firewall_status::StatusConditional>,
    ) {
        use headquarter_protocol::{FirewallStatusReply, FirewallStatusResult as ResultCode};

        use crate::modules::palladium::ReadError;
        use crate::modules::palladium::status::{StatusRead, read_status};

        if offer.validate().is_err() {
            return;
        }
        let Some(open) = self.connection.as_mut().filter(|open| !open.next) else {
            return;
        };
        let Some(path) = self.config.palladium_socket.as_ref() else {
            return;
        };
        let deadline = Instant::now() + Duration::from_millis(u64::from(offer.budget_ms));
        let (result, cache_proof) = match read_status(path, condition, deadline) {
            Ok(StatusRead::Full(status, proof)) => (ResultCode::Available(status), proof),
            Ok(StatusRead::Unchanged(stamp)) => (ResultCode::Unchanged, Some(stamp)),
            Err(error) => {
                let result = match error {
                    ReadError::ServiceStopped => ResultCode::Stopped,
                    ReadError::PermissionDenied => ResultCode::Denied,
                    ReadError::Incompatible => ResultCode::Incompatible,
                    _ => ResultCode::Unavailable,
                };
                (result, None)
            }
        };
        if Instant::now() >= deadline {
            return;
        }
        let (body, gzip) = encode(&FirewallStatusReply {
            nonce: offer.nonce,
            result,
            sent: now(),
            cache_proof,
        });
        let response = open
            .http
            .post_before(paths::FIREWALL_STATUS, &body, gzip, deadline, 1024);
        if !response.is_ok_and(|response| !response.close && response.status == 204) {
            self.connection = None;
        }
    }

    #[cfg(all(target_os = "linux", feature = "palladium"))]
    fn send_firewall_policy(
        &mut self,
        offer: headquarter_protocol::FirewallRead,
        condition: Option<&headquarter_protocol::firewall_policy::PolicyConditional>,
    ) {
        use headquarter_protocol::firewall_policy::{
            FirewallPolicyReply, FirewallPolicyResult as ResultCode, MAX_POLICY_REPLY_BYTES,
            PolicyCacheProof,
        };

        use crate::modules::palladium::policy::{ConditionalSnapshot, read_conditional_policy};
        use crate::modules::palladium::{PolicySnapshotError, ReadError, read_policy_snapshot};

        if offer.validate().is_err() {
            return;
        }
        let Some(open) = self.connection.as_mut().filter(|open| !open.next) else {
            return;
        };
        let Some(path) = self.config.palladium_policy_socket.as_ref() else {
            return;
        };
        let deadline = Instant::now() + Duration::from_millis(u64::from(offer.budget_ms));
        let response = match condition {
            Some(condition) => read_conditional_policy(path, condition, deadline),
            None => read_policy_snapshot(path, deadline)
                .map(|snapshot| ConditionalSnapshot::Full(snapshot, None)),
        };
        let (result, stamp) = match response {
            Ok(ConditionalSnapshot::Full(snapshot, stamp)) => {
                (ResultCode::Available(snapshot), stamp)
            }
            Ok(ConditionalSnapshot::Unchanged(stamp)) => (ResultCode::Unchanged, Some(stamp)),
            Err(error) => {
                let result = match error {
                    PolicySnapshotError::Changed => ResultCode::Changed,
                    PolicySnapshotError::Read(ReadError::ServiceStopped) => ResultCode::Stopped,
                    PolicySnapshotError::Read(ReadError::PermissionDenied) => ResultCode::Denied,
                    PolicySnapshotError::Read(ReadError::Incompatible) => ResultCode::Incompatible,
                    PolicySnapshotError::Read(ReadError::Oversized) => ResultCode::Oversized,
                    _ => ResultCode::Unavailable,
                };
                (result, None)
            }
        };
        let mut reply = FirewallPolicyReply {
            nonce: offer.nonce,
            result,
            sent: now(),
            proof: stamp.map(|stamp| PolicyCacheProof {
                version: PolicyCacheProof::VERSION,
                stamp,
            }),
        };
        let mut body = serde_json::to_vec(&reply).expect("typed policy reply");
        if body.len() > MAX_POLICY_REPLY_BYTES
            && matches!(reply.result, ResultCode::Available(_))
            && reply.proof.take().is_some()
        {
            body = serde_json::to_vec(&reply).expect("typed policy reply without proof");
        }
        if body.len() > MAX_POLICY_REPLY_BYTES {
            reply.result = ResultCode::Oversized;
            reply.proof = None;
            body = serde_json::to_vec(&reply).expect("typed policy reply");
        }
        if Instant::now() >= deadline {
            return;
        }
        let response = open
            .http
            .post_before(paths::FIREWALL_POLICY, &body, false, deadline, 1024);
        if !response.is_ok_and(|response| !response.close && response.status == 204) {
            self.connection = None;
        }
    }

    #[cfg(all(target_os = "linux", feature = "palladium"))]
    fn send_firewall_policy_preview(
        &mut self,
        offer: headquarter_protocol::firewall_management::PolicyPreviewOffer,
    ) {
        use headquarter_protocol::firewall_management::{
            PolicyPreviewOutcome as Outcome, PolicyPreviewReply,
        };

        use crate::modules::palladium::{ReadError, management::preview_rule};

        if offer.read.validate().is_err() {
            return;
        }
        let Some(open) = self.connection.as_mut().filter(|open| !open.next) else {
            return;
        };
        let Some(path) = self.config.palladium_policy_preview_socket.as_deref() else {
            return;
        };
        let deadline = Instant::now() + Duration::from_millis(u64::from(offer.read.budget_ms));
        let result = match preview_rule(path, &offer.preview, deadline) {
            Ok(result) => Outcome::Available(result),
            Err(error) => match error {
                ReadError::InvalidRequest => Outcome::Invalid,
                ReadError::StaleRevision => Outcome::StaleRevision,
                ReadError::StaleTarget => Outcome::StaleTarget,
                ReadError::PermissionDenied => Outcome::Denied,
                ReadError::ServiceStopped => Outcome::Stopped,
                ReadError::Incompatible | ReadError::Oversized => Outcome::Incompatible,
                ReadError::Unsupported => Outcome::Unsupported,
                _ => Outcome::Unavailable,
            },
        };
        if Instant::now() >= deadline {
            return;
        }
        let (body, gzip) = encode(&PolicyPreviewReply {
            nonce: offer.read.nonce,
            sent: now(),
            result,
        });
        let response = open.http.post_before(
            paths::FIREWALL_POLICY_PREVIEW_REPLY,
            &body,
            gzip,
            deadline,
            1024,
        );
        if !response.is_ok_and(|response| !response.close && response.status == 204) {
            self.connection = None;
        }
    }

    #[cfg(all(target_os = "linux", feature = "palladium"))]
    fn send_firewall_activity(
        &mut self,
        offer: headquarter_protocol::firewall_activity::FirewallActivityOffer,
    ) {
        let Some(open) = self.connection.as_mut().filter(|open| !open.next) else {
            return;
        };
        let Some(path) = self.config.palladium_activity_socket.as_deref() else {
            return;
        };
        let deadline = Instant::now() + Duration::from_millis(u64::from(offer.read.budget_ms));
        let Some(body) = open.activity.callback(path, &offer, deadline) else {
            return;
        };
        let response =
            open.http
                .post_before(paths::FIREWALL_ACTIVITY_REPLY, &body, false, deadline, 1024);
        if !response.is_ok_and(|response| !response.close && response.status == 204) {
            self.connection = None;
        }
    }

    /// Generates the next key (unless one waits from an earlier attempt), tells the hub its hash
    /// on the current connection, and reconnects with it ([ADR-009], "Device Key Rotation").
    ///
    /// [ADR-009]: https://github.com/host39/headquarter/blob/main/docs/adr/009-device-enrollment-identity-and-trust.md
    fn rotate(&mut self) -> Result<(), Failure> {
        let key = match &self.next {
            Some(next) => next.key,
            None => {
                let next = Identity::generate()?;
                self.store
                    .write(NEXT_KEY, next.pkcs8())
                    .map_err(Failure::State)?;
                let key = next.key;
                self.next = Some(next);
                key
            }
        };
        let message = Rotate { key, sent: now() };
        self.request(paths::ROTATE, encode(&message), REQUEST_TIMEOUT)?;
        tracing::info!(fingerprint = %key.fingerprint(), "agent.key.rotating");
        self.connection = None;
        Ok(())
    }

    /// Runs one command and returns its result, or `None` for an id it already ran.
    fn command(&mut self, command: &Command) -> Option<CommandResult> {
        if self.seen.contains(&command.id) {
            return None;
        }
        if self.seen.len() == SEEN {
            self.seen.pop_front();
        }
        self.seen.push_back(command.id);
        let outcome = match self.permit(command) {
            Err(reason) => Outcome::Refused { reason },
            #[cfg(feature = "update")]
            Ok(Action::AgentUpdate(update)) => self.update(command.id, &update.version)?,
            Ok(action) => self.modules.apply(&action),
        };
        tracing::info!(
            command = %command.id,
            capability = %command.capability,
            outcome = ?outcome,
            "agent.command.finished"
        );
        Some(CommandResult {
            id: command.id,
            outcome,
        })
    }

    /// Fetches and checks release `version` and hands it to the updater, whose outcome becomes
    /// the result later; `None` once handed over, the failure otherwise.
    #[cfg(feature = "update")]
    fn update(&mut self, command: Uuid, version: &str) -> Option<Outcome> {
        let paths = self.config.updates();
        let keys = self.keys.clone();
        let handed = update::Install::detect(self.platform, Path::new("/"))
            .and_then(|install| {
                let mut fetch = |version: &str, file: &str| self.download(version, file);
                update::prepare(&mut fetch, &keys, &install, &paths, command, version)
            })
            .and_then(|()| match self.platform {
                // A procd service of its own, so the agent's restart does not end it. `restart`,
                // because procd ignores `start` for an instance it already holds unchanged.
                Platform::OpenWrt => crate::process::run(
                    "/etc/init.d/headquarter-agent-update",
                    &["restart"],
                    crate::process::TIMEOUT,
                )
                .map(drop),
                // The `.path` unit starts the update unit when the request appears, and launchd
                // the updater on macOS.
                Platform::Linux | Platform::MacOs => Ok(()),
                #[cfg(windows)]
                Platform::Windows => crate::windows::start_updater(),
                #[cfg(not(windows))]
                Platform::Windows => Err("this is not a Windows build".to_owned()),
                // Not reached: `Install::detect` refuses Android, where the app updates itself.
                Platform::Android => Err("Android updates go through the app".to_owned()),
            });
        match handed {
            Ok(()) => {
                tracing::info!(command = %command, version, "agent.update.requested");
                None
            }
            Err(reason) => Some(Outcome::Failed {
                reason: clean(&reason),
            }),
        }
    }

    /// One file of a release from the hub's update endpoint.
    #[cfg(feature = "update")]
    fn download(&mut self, version: &str, file: &str) -> Result<Vec<u8>, String> {
        let message = Download {
            version: version.to_owned(),
            file: file.to_owned(),
            sent: now(),
        };
        self.exchange(
            paths::UPDATE,
            encode(&message),
            DOWNLOAD_TIMEOUT,
            ARTIFACT_BYTES,
        )
        .map_err(|failure| format!("{file} of {version} did not download: {failure}"))
    }

    /// After a successful poll: tells a waiting updater that this version came back, once per
    /// run, and queues the outcome of an update the updater finished.
    #[cfg(feature = "update")]
    fn check_update(&mut self) {
        let paths = self.config.updates();
        if !self.healthy {
            match update::healthy(&paths) {
                Ok(()) => self.healthy = true,
                Err(error) => tracing::warn!(error = %error, "agent.update.health-not-written"),
            }
        }
        if self.reporting.is_none()
            && let Some(done) = update::outcome(&paths)
        {
            tracing::info!(command = %done.command, outcome = ?done.outcome, "agent.update.outcome");
            self.reporting = Some(done.command);
            self.keep(CommandResult {
                id: done.command,
                outcome: done.outcome,
            });
        }
    }

    /// Queues a result for the hub, dropping the oldest once [`MAX_RESULTS`] wait.
    fn keep(&mut self, mut result: CommandResult) {
        // The hub refuses a reason that is empty, too long or has control characters.
        if let Outcome::Failed { reason } = &mut result.outcome {
            *reason = end_of(reason, TEXT_BYTES);
            if reason.is_empty() {
                "it failed without saying why".clone_into(reason);
            }
        }
        if self.results.len() == MAX_RESULTS {
            self.results.remove(0);
        }
        self.results.push(result);
    }

    /// The typed action, if this build can run it and both policies allow it now.
    fn permit(&self, command: &Command) -> Result<Action, Refusal> {
        let action = command.action(self.platform)?;
        if self.policy.read_only {
            return Err(Refusal::ReadOnly);
        }
        if !self
            .modules
            .capabilities(&self.config, self.platform)
            .contains(&action.capability())
        {
            return Err(Refusal::Unsupported);
        }
        self.policy
            .permit(&self.saved.settings.policy, action.capability())?;
        Ok(action)
    }

    /// How long to wait after a failure.
    fn delay(&mut self, failure: &Failure) -> Duration {
        match failure {
            // A kept-alive connection was closed; a new one may work at once.
            Failure::Closed => Duration::ZERO,
            Failure::Status {
                status: 429 | 503,
                retry_after: Some(after),
                ..
            } => (*after).min(self.timing.refused),
            Failure::Status {
                status: status @ (401 | 403 | 426),
                ..
            } => {
                let now_at = Instant::now();
                if self.quiet_until.is_none_or(|until| now_at >= until) {
                    let key = if *status == 426 {
                        "agent.protocol.outdated"
                    } else {
                        "agent.hub.refused"
                    };
                    tracing::warn!(error = %failure, "{key}");
                    self.quiet_until = Some(now_at + QUIET);
                }
                self.backoff.next(self.timing.refused)
            }
            _ => {
                tracing::warn!(error = %failure, "agent.hub.failed");
                self.backoff.next(self.timing.network)
            }
        }
    }
}

/// How the config says to reach the hub.
pub(crate) fn route(config: &Config) -> Route<'_> {
    Route {
        hub: config.address(),
        source: config.source,
        interface: config.interface.as_deref(),
    }
}

/// A random delay up to `most`.
fn jitter(most: Duration) -> Duration {
    Duration::from_millis(random(u64::try_from(most.as_millis()).unwrap_or(u64::MAX)))
}

/// A failure reason as message text: one line, at most [`TEXT_BYTES`] bytes, never empty.
pub(crate) fn clean(reason: &str) -> String {
    let line: String = reason
        .chars()
        .map(|character| {
            if character.is_control() {
                ' '
            } else {
                character
            }
        })
        .collect();
    let mut line = line.trim().to_owned();
    while line.len() > TEXT_BYTES {
        line.pop();
    }
    if line.is_empty() {
        "failed".to_owned()
    } else {
        line
    }
}

/// Takes values of fields outside `shared` out of `samples`, and samples left empty.
fn keep_shared(samples: &mut Vec<Sample>, shared: &BTreeSet<FieldId>) {
    for sample in samples.iter_mut() {
        sample.values.retain(|field, _| shared.contains(field));
    }
    samples.retain(|sample| !sample.values.is_empty());
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};
    use std::path::PathBuf;

    use headquarter_protocol::{CapabilityId, DnsServers, FieldId, KeyHash, Policy, Value};
    use serde_json::json;

    use super::*;
    use crate::modules::{Actuator, Collector};

    /// The DNS actuator of a router, answering `result`.
    struct Dns {
        result: Result<(), String>,
    }

    impl Actuator for Dns {
        fn capability(&self) -> CapabilityId {
            CapabilityId::DnsServers
        }

        fn apply(&mut self, _action: &Action) -> Result<(), String> {
            self.result.clone()
        }
    }

    struct Health;

    impl Collector for Health {
        fn fields(&self, _platform: Platform) -> Vec<FieldId> {
            vec![FieldId::Cpu, FieldId::Memory]
        }

        fn collect(&mut self, wanted: &BTreeSet<FieldId>, values: &mut BTreeMap<FieldId, Value>) {
            for field in wanted {
                values.insert(*field, Value::Number(10.0));
            }
        }
    }

    /// An enrolled agent with `config` (JSON fields besides the hub and state), the owner
    /// policy `owner`, and a DNS actuator that answers `result`, as on a router.
    fn enrolled(config: serde_json::Value, owner: Policy, result: Result<(), String>) -> Agent {
        let state = std::env::temp_dir().join(format!("hq-agent-loop-{}", Uuid::now_v7()));
        let store = Store::open(&state, None).expect("store");
        let settings = Settings {
            version: 1,
            interval: 60,
            wait: 45,
            policy: owner,
            pins: vec![KeyHash([1; 32])],
        };
        store
            .save(&Saved {
                read_only: false,
                device: Uuid::from_u128(1),
                pins: settings.pins.clone(),
                settings,
            })
            .expect("save");
        let identity = Identity::generate().expect("key");
        store.write(KEY, identity.pkcs8()).expect("key");
        let mut config = config;
        config["hub"] = json!("127.0.0.1:1");
        config["state"] = json!(state);
        let config: Config = serde_json::from_value(config).expect("config");
        let modules = Modules {
            collectors: vec![Box::new(Health)],
            tails: Vec::new(),
            actuators: vec![Box::new(Dns { result })],
        };
        let mut agent =
            Agent::start(config, modules, Timing::default(), Keys::builtin()).expect("start");
        agent.platform = Platform::OpenWrt;
        agent.policy = agent.modules.policy(&agent.config, agent.platform);
        agent
    }

    fn owner(fields: &[FieldId], capabilities: &[CapabilityId]) -> Policy {
        Policy {
            fields: fields.iter().copied().collect(),
            capabilities: capabilities.iter().copied().collect(),
            ..Default::default()
        }
    }

    fn change(id: u128) -> Command {
        Command::new(
            Uuid::from_u128(id),
            &Action::DnsServers(DnsServers {
                servers: Vec::new(),
            }),
        )
    }

    fn outcome(agent: &mut Agent, command: &Command) -> Option<Outcome> {
        agent.command(command).map(|result| result.outcome)
    }

    fn state(agent: &Agent) -> PathBuf {
        agent.config.state.clone()
    }

    #[test]
    fn a_device_enrolled_as_read_only_takes_no_change_whatever_the_hub_says() {
        let allowed = owner(&[], &[CapabilityId::DnsServers]);
        let mut first = enrolled(json!({ "capabilities": ["dns.servers"] }), allowed, Ok(()));
        first.saved.read_only = true;
        first.store.save(&first.saved).expect("save enrollment");
        let mut agent = Agent::start_with(
            first.config,
            |config| {
                assert!(config.read_only);
                first.modules
            },
            Timing::default(),
            Keys::builtin(),
        )
        .expect("restart");
        agent.platform = Platform::OpenWrt;
        assert!(agent.modules.actuators.is_empty());
        assert!(
            agent
                .modules
                .capabilities(&agent.config, agent.platform)
                .is_empty()
        );
        assert!(agent.policy.read_only && agent.policy.capabilities.is_empty());
        assert_eq!(
            outcome(&mut agent, &change(1)),
            Some(Outcome::Refused {
                reason: Refusal::ReadOnly
            })
        );
        let update = Command::new(
            Uuid::from_u128(2),
            &Action::AgentUpdate(headquarter_protocol::Update {
                version: "1.0.0".to_owned(),
            }),
        );
        assert_eq!(agent.permit(&update), Err(Refusal::ReadOnly));
        fs_cleanup(&state(&agent));
    }

    #[test]
    fn waiting_samples_lose_what_is_switched_off_by_now() {
        let sample = |fields: &[FieldId]| Sample {
            time: 1,
            values: fields
                .iter()
                .map(|field| (*field, Value::Number(1.0)))
                .collect(),
        };
        let mut samples = vec![
            sample(&[FieldId::Cpu, FieldId::Memory]),
            sample(&[FieldId::Memory]),
        ];
        keep_shared(&mut samples, &BTreeSet::from([FieldId::Cpu]));
        assert_eq!(samples, [sample(&[FieldId::Cpu])]);
    }

    #[test]
    fn runs_permitted_commands_once() {
        let allowed = json!({ "capabilities": ["dns.servers"] });
        let mut agent = enrolled(
            allowed.clone(),
            owner(&[], &[CapabilityId::DnsServers]),
            Ok(()),
        );
        assert_eq!(outcome(&mut agent, &change(1)), Some(Outcome::Applied));
        assert_eq!(outcome(&mut agent, &change(1)), None);

        let unknown = Command {
            id: Uuid::from_u128(2),
            capability: "lights.off".to_owned(),
            arguments: json!({}),
        };
        let invalid = Command {
            id: Uuid::from_u128(3),
            capability: "dns.servers".to_owned(),
            arguments: json!({ "servers": ["not an address"] }),
        };
        assert_eq!(
            outcome(&mut agent, &unknown),
            Some(Outcome::Refused {
                reason: Refusal::Unsupported
            })
        );
        assert_eq!(
            outcome(&mut agent, &invalid),
            Some(Outcome::Refused {
                reason: Refusal::Invalid
            })
        );
        fs_cleanup(&state(&agent));

        let mut failing = agent_with_failure(allowed);
        assert_eq!(
            outcome(&mut failing, &change(4)),
            Some(Outcome::Failed {
                reason: "signature check failed".to_owned()
            })
        );
        fs_cleanup(&state(&failing));
    }

    fn agent_with_failure(config: serde_json::Value) -> Agent {
        enrolled(
            config,
            owner(&[], &[CapabilityId::DnsServers]),
            Err("signature check\nfailed".to_owned()),
        )
    }

    #[test]
    fn refuses_what_either_policy_forbids() {
        let cases = [
            (
                json!({}),
                &[CapabilityId::DnsServers][..],
                Refusal::DeviceOff,
            ),
            (
                json!({ "capabilities": ["dns.servers"] }),
                &[][..],
                Refusal::OwnerOff,
            ),
            (
                json!({ "capabilities": ["dns.servers"], "read_only": true }),
                &[CapabilityId::DnsServers][..],
                Refusal::ReadOnly,
            ),
        ];
        for (config, capabilities, reason) in cases {
            let mut agent = enrolled(config, owner(&[], capabilities), Ok(()));
            assert_eq!(
                outcome(&mut agent, &change(1)),
                Some(Outcome::Refused { reason })
            );
            fs_cleanup(&state(&agent));
        }
    }

    #[test]
    fn collects_only_what_both_policies_share() {
        // The device allows both fields, the owner shares one.
        let mut agent = enrolled(json!({}), owner(&[FieldId::Cpu], &[]), Ok(()));
        agent.report_at = Some(Instant::now());
        agent.collect();
        let samples = agent.buffer.batch(usize::MAX, usize::MAX);
        assert_eq!(samples.len(), 1);
        assert_eq!(
            samples[0].values.keys().copied().collect::<Vec<_>>(),
            [FieldId::Cpu]
        );
        assert!(agent.report_at.is_some_and(|at| at > Instant::now()));
        fs_cleanup(&state(&agent));

        // The config narrows the device policy below what the owner shares.
        let mut agent = enrolled(
            json!({ "fields": ["health.memory"] }),
            owner(&[FieldId::Cpu], &[]),
            Ok(()),
        );
        agent.report_at = Some(Instant::now());
        agent.collect();
        assert!(agent.buffer.is_empty());
        fs_cleanup(&state(&agent));
    }

    /// Gives `count` logread lines per read, at error level, numbered from 0.
    struct Burst {
        count: usize,
        reads: usize,
    }

    impl crate::modules::Tail for Burst {
        fn fields(&self, _platform: Platform) -> Vec<FieldId> {
            vec![FieldId::Logread]
        }

        fn read(&mut self, policy: &Policy, lines: &mut Vec<Line>) {
            self.reads += 1;
            if !policy.fields.contains(&FieldId::Logread) {
                return;
            }
            for number in 0..self.count {
                lines.push(Line {
                    time: 1,
                    level: headquarter_protocol::Level::Error,
                    source: headquarter_protocol::Source::Logread,
                    name: "dnsmasq".to_owned(),
                    path: None,
                    message: format!("line {number:04}"),
                    extra: std::collections::BTreeMap::new(),
                });
            }
            // A careless tail: a line of a source nobody shares.
            lines.push(Line {
                source: headquarter_protocol::Source::Journal,
                ..lines[lines.len() - 1].clone()
            });
        }
    }

    #[test]
    fn buffers_shared_log_lines_and_counts_what_it_drops() {
        let mut agent = enrolled(
            json!({ "log_buffer": 4096 }),
            owner(&[FieldId::Logread], &[]),
            Ok(()),
        );
        agent.modules.tails.push(Box::new(Burst {
            count: 200,
            reads: 0,
        }));
        agent.policy = agent.modules.policy(&agent.config, agent.platform);
        assert!(agent.policy.fields.contains(&FieldId::Logread));
        agent.read_logs();
        let lines = agent.logs.batch(usize::MAX, usize::MAX);
        assert!(lines.len() < 200, "the 4 KiB buffer holds fewer lines");
        assert_eq!(
            lines.last().map(|line| line.message.as_str()),
            Some("line 0199")
        );
        assert!(
            lines
                .iter()
                .all(|line| line.source == headquarter_protocol::Source::Logread)
        );
        assert_eq!(agent.dropped, 200 - lines.len() as u64);
        assert!(agent.logs_at.is_some_and(|at| at > Instant::now()));
        // Not due yet: nothing is read.
        agent.read_logs();
        assert_eq!(agent.logs.batch(usize::MAX, usize::MAX).len(), lines.len());
        fs_cleanup(&state(&agent));

        // The owner shares no log source: no read is scheduled.
        let mut agent = enrolled(json!({}), owner(&[FieldId::Cpu], &[]), Ok(()));
        agent.read_logs();
        assert!(agent.logs_at.is_none() && agent.logs.is_empty());
        fs_cleanup(&state(&agent));
    }

    #[test]
    fn the_config_can_lengthen_the_interval() {
        let agent = enrolled(json!({ "interval": 600 }), Policy::default(), Ok(()));
        assert_eq!(agent.interval(), Duration::from_secs(600));
        fs_cleanup(&state(&agent));
    }

    fn fs_cleanup(state: &std::path::Path) {
        std::fs::remove_dir_all(state).expect("cleanup");
    }

    #[test]
    fn cleans_failure_reasons() {
        assert_eq!(clean("  no such\nroute "), "no such route");
        assert_eq!(clean(""), "failed");
        assert_eq!(clean(&"é".repeat(200)).len(), 256);
    }
}
