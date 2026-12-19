//! The agent against the hub's real device listener over mutual TLS: it enrolls, waits for
//! approval, announces itself, reports, keeps polling (the heartbeat), survives a hub restart,
//! rotates its key when an administrator asks, and backs off once revoked. It also runs an
//! allowed change and reports its outcome, and a Read Only device refuses changes.

use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use headquarter_agent::store::KEY;
use headquarter_agent::{Actuator, Agent, Config, Modules, Store, Timing, enroll};
use headquarter_api::create_device_app;
use headquarter_api::helpers::hub_keys::HubKeyFiles;
use headquarter_api::helpers::limits::Network;
use headquarter_api::helpers::listener;
use headquarter_api::helpers::polls::Polls;
use headquarter_core::testing::MemoryDevices;
use headquarter_core::{
    AgentService, Caller, CommandService, CommandState, Device, DeviceRepository, DeviceService,
    DeviceUpdate, HubKeys, Level, NewToken, SharingUpdate, SystemClock, TelemetryService,
};
use headquarter_protocol::{
    Action, CapabilityId, FieldId, KeyHash, Platform, Refusal, State, Token, Update,
};
use tokio::net::TcpListener;
use tokio::runtime::Runtime;
use uuid::Uuid;

/// The hub on its own runtime, so dropping the runtime ends every connection like a restart.
struct Hub {
    runtime: Option<Runtime>,
    address: SocketAddr,
    keys: Arc<HubKeyFiles>,
    devices: DeviceService,
    repository: Arc<MemoryDevices>,
    polls: Arc<Polls>,
    admin: Caller,
}

impl Hub {
    fn start(directory: &Path) -> Self {
        let keys = Arc::new(
            HubKeyFiles::open(&directory.join("hub-key.der"), provider()).expect("hub key"),
        );
        let repository = Arc::new(MemoryDevices::default());
        let devices = DeviceService::new(repository.clone(), Arc::new(SystemClock), keys.clone());
        let mut hub = Self {
            runtime: None,
            address: SocketAddr::from(([127, 0, 0, 1], 0)),
            keys,
            devices,
            repository,
            polls: Arc::default(),
            admin: Caller::Account {
                id: Uuid::now_v7(),
                level: Level::Administrator,
            },
        };
        hub.serve();
        hub
    }

    /// Starts the device listener on a new runtime, on the same port after the first start.
    fn serve(&mut self) {
        let runtime = Runtime::new().expect("runtime");
        let clock = Arc::new(SystemClock);
        // A one second wait keeps idle polls short.
        let agent = AgentService::new(self.repository.clone(), clock.clone(), self.keys.clone(), 1);
        let telemetry =
            TelemetryService::new(self.repository.clone(), self.repository.clone(), clock, 1);
        let app = create_device_app(agent, self.devices.clone(), telemetry, self.polls.clone());
        let tls = Arc::new(listener::tls(provider(), self.keys.clone()).expect("tls"));
        let networks: Arc<[Network]> = Arc::from(Network::list("127.0.0.0/8").expect("networks"));
        let address = self.address;
        self.address = runtime.block_on(async move {
            let socket = TcpListener::bind(address).await.expect("bind");
            let address = socket.local_addr().expect("address");
            tokio::spawn(listener::serve(socket, tls, networks, app));
            address
        });
        self.runtime = Some(runtime);
    }

    /// Stops the hub, dropping every connection and held poll, and starts it again.
    fn restart(&mut self) {
        if let Some(runtime) = self.runtime.take() {
            runtime.shutdown_timeout(Duration::from_secs(1));
        }
        thread::sleep(Duration::from_millis(300));
        self.serve();
    }

    fn block_on<T>(&self, future: impl Future<Output = T>) -> T {
        self.runtime.as_ref().expect("running").block_on(future)
    }

    fn token(&self) -> Token {
        let input = NewToken {
            name: Some("Server".to_owned()),
            platform: Some(Platform::Linux),
            ..NewToken::default()
        };
        self.block_on(self.devices.create_token(&self.admin, input))
            .expect("token")
            .0
    }

    fn device(&self, id: Uuid) -> Device {
        self.block_on(self.repository.get(id))
            .expect("read")
            .expect("device")
    }

    fn pin(&self) -> KeyHash {
        self.keys.pins().current
    }
}

fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

fn timing() -> Timing {
    Timing {
        backoff: Duration::from_millis(50),
        network: Duration::from_millis(300),
        refused: Duration::from_millis(300),
        spread: Duration::ZERO,
    }
}

fn config(hub: SocketAddr, state: &Path) -> Config {
    write_config(serde_json::json!({
        "hub": hub.to_string(),
        "state": state,
        "log": "debug",
    }))
}

/// Writes the config next to `json["state"]` and loads it.
fn write_config(json: serde_json::Value) -> Config {
    let state = PathBuf::from(json["state"].as_str().expect("state"));
    let path = state.with_extension("json");
    fs::write(&path, json.to_string()).expect("config");
    Config::load(&path).expect("valid config")
}

/// Waits up to ten seconds for `check`.
fn eventually(what: &str, mut check: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while !check() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        thread::sleep(Duration::from_millis(50));
    }
}

struct Running {
    stop: Arc<AtomicBool>,
    thread: thread::JoinHandle<()>,
}

/// Starts the agent on its own thread, as the binary runs it.
fn run(config: Config) -> Running {
    run_with(config, Modules::builtin)
}

fn run_with(config: Config, modules: impl FnOnce() -> Modules + Send + 'static) -> Running {
    let stop = Arc::new(AtomicBool::new(false));
    let flag = stop.clone();
    let thread = thread::spawn(move || {
        let mut agent = Agent::start(config, modules(), timing()).expect("start");
        agent.run(&flag);
    });
    Running { stop, thread }
}

fn temporary() -> PathBuf {
    std::env::temp_dir().join(format!("hq-agent-e2e-{}", Uuid::now_v7()))
}

#[test]
fn enrolls_reports_survives_a_restart_rotates_and_stops_when_revoked() {
    let directory = temporary();
    fs::create_dir_all(&directory).expect("directory");
    let mut hub = Hub::start(&directory);
    let config = config(hub.address, &directory.join("state"));

    // A token that pins another hub fails the handshake and leaves nothing behind.
    let mut wrong = hub.token();
    wrong.pin = KeyHash([9; 32]);
    assert!(enroll(&config, &Modules::builtin(), wrong).is_err());
    assert_eq!(
        Store::open(&config.state)
            .expect("store")
            .load()
            .expect("load"),
        None
    );

    let enrolled = enroll(&config, &Modules::builtin(), hub.token()).expect("enrolled");
    assert_eq!(enrolled.state, State::Pending);
    assert_eq!(enrolled.settings.pins, vec![hub.pin()]);
    let id = enrolled.device;
    let device = hub.device(id);
    let store = Store::open(&config.state).expect("store");
    let key = store.read(KEY).expect("read").expect("key");
    let identity = headquarter_agent::identity::Identity::load(key).expect("identity");
    assert_eq!(device.key, identity.key);

    let running = run(config.clone());

    // Pending: the agent polls (last seen moves) but sends nothing else.
    let enrolled_at = device.last_seen_at;
    eventually("a heartbeat while pending", || {
        hub.device(id).last_seen_at > enrolled_at
    });
    assert!(hub.repository.readings(id).is_empty());

    hub.block_on(hub.devices.approve(&hub.admin, id))
        .expect("approved");
    hub.polls.wake(id);
    eventually("the first report", || {
        hub.repository.readings(id).contains_key(&FieldId::Hostname)
    });
    let device = hub.device(id);
    assert_eq!(device.agent, headquarter_agent::VERSION);
    assert!(device.device_policy.fields.contains(&FieldId::Uptime));
    assert!(device.device_policy.capabilities.is_empty());
    // Only fields the device can read and the owner shares; nothing the machine lacks.
    let readings = hub.repository.readings(id);
    let effective = device.effective();
    assert!(
        readings
            .keys()
            .all(|field| effective.fields.contains(field))
    );
    assert!(
        device
            .device_policy
            .unavailable
            .iter()
            .all(|field| !readings.contains_key(field))
    );

    // The hub goes away and comes back on the same port; the agent reconnects by itself.
    hub.restart();
    let restarted: DateTime<Utc> = Utc::now();
    eventually("a heartbeat after the restart", || {
        hub.device(id).last_seen_at > restarted
    });

    // An administrator asks for a new device key.
    let old_key = hub.device(id).key;
    hub.block_on(hub.devices.rotate_key(&hub.admin, id))
        .expect("rotation requested");
    hub.polls.wake(id);
    eventually("the rotated key in use", || {
        let device = hub.device(id);
        device.key != old_key && device.rotation_requested_at.is_none()
    });
    eventually("the key file replaced", || {
        let stored = store.read(KEY).expect("read").expect("key");
        let rotated = headquarter_agent::identity::Identity::load(stored).expect("identity");
        rotated.key == hub.device(id).key
            && store
                .read(headquarter_agent::store::NEXT_KEY)
                .expect("read")
                .is_none()
    });

    // Revoked: the agent is refused and keeps backing off without ending.
    hub.block_on(hub.devices.revoke(&hub.admin, id))
        .expect("revoked");
    hub.polls.wake(id);
    let revoked_seen = hub.device(id).last_seen_at;
    thread::sleep(Duration::from_millis(800));
    assert!(!running.thread.is_finished());
    assert!(hub.device(id).last_seen_at <= revoked_seen + chrono::TimeDelta::seconds(1));

    running.stop.store(true, Ordering::Relaxed);
    running.thread.join().expect("agent thread");
    drop(hub);
    fs::remove_dir_all(&directory).expect("cleanup");
}

/// Counts the updates it was asked to install, and installs nothing.
struct Updater(Arc<AtomicUsize>);

impl Actuator for Updater {
    fn capability(&self) -> CapabilityId {
        CapabilityId::AgentUpdate
    }

    fn apply(&mut self, _action: &Action) -> Result<(), String> {
        self.0.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }
}

#[test]
fn runs_an_allowed_change_and_refuses_changes_on_a_read_only_device() {
    let directory = temporary();
    fs::create_dir_all(&directory).expect("directory");
    let hub = Hub::start(&directory);
    let config = write_config(serde_json::json!({
        "hub": hub.address.to_string(),
        "state": directory.join("state"),
        "log": "debug",
        "capabilities": ["agent.update"],
    }));
    let applied = Arc::new(AtomicUsize::new(0));
    let counter = applied.clone();
    let modules = move || {
        let mut modules = Modules::builtin();
        modules.actuators.push(Box::new(Updater(counter)));
        modules
    };
    let enrolled = enroll(&config, &modules.clone()(), hub.token()).expect("enrolled");
    let id = enrolled.device;
    assert!(
        hub.device(id)
            .device_policy
            .capabilities
            .contains(&CapabilityId::AgentUpdate)
    );
    hub.block_on(hub.devices.approve(&hub.admin, id))
        .expect("approved");
    let running = run_with(config, modules);

    let clock = Arc::new(SystemClock);
    let commands = CommandService::new(hub.repository.clone(), clock.clone());
    let telemetry = TelemetryService::new(hub.repository.clone(), hub.repository.clone(), clock, 1);
    // The administrator owns this server, so they turn the capability on as its owner.
    let sharing = SharingUpdate {
        capabilities: [("agent.update".to_owned(), true)].into(),
        ..SharingUpdate::default()
    };
    hub.block_on(telemetry.share(&hub.admin, id, sharing))
        .expect("shared");
    hub.polls.wake(id);
    let update = || {
        Action::AgentUpdate(Update {
            version: "0.2.0".to_owned(),
        })
    };
    let sent = hub
        .block_on(commands.send(&hub.admin, &[id], update()))
        .expect("sent")
        .remove(0);
    assert_eq!(sent.state, CommandState::Queued);
    hub.polls.wake(id);
    eventually("the applied result", || {
        hub.block_on(commands.get(&hub.admin, sent.id))
            .expect("command")
            .state
            == CommandState::Applied
    });
    assert_eq!(applied.load(Ordering::Relaxed), 1);

    // Read Only: the hub refuses at once and nothing reaches the device.
    hub.block_on(hub.devices.update(
        &hub.admin,
        id,
        DeviceUpdate {
            read_only: Some(true),
            ..DeviceUpdate::default()
        },
    ))
    .expect("read only");
    let refused = hub
        .block_on(commands.send(&hub.admin, &[id], update()))
        .expect("sent")
        .remove(0);
    assert_eq!(refused.state, CommandState::Refused);
    assert_eq!(refused.reason.as_deref(), Some(Refusal::ReadOnly.id()));
    thread::sleep(Duration::from_millis(500));
    assert_eq!(applied.load(Ordering::Relaxed), 1);

    running.stop.store(true, Ordering::Relaxed);
    running.thread.join().expect("agent thread");
    drop(hub);
    fs::remove_dir_all(&directory).expect("cleanup");
}
